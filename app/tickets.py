from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from . import db
from .models import Ticket, Incident, GRAVITES, EDITEURS
from .utils import (roles_requis, journaliser, utilisateurs_assignables, utilisateur_assignable, entier, texte,
                    retour_sur)
from .workflow import notifier

bp = Blueprint("tickets", __name__, url_prefix="/tickets")
STATUTS = {"ouvert": "Ouvert", "en_cours": "En cours", "termine": "Terminé"}


@bp.route("/")
@login_required
def liste():
    mes, statut = request.args.get("mes") == "1", request.args.get("statut", "")
    q = Ticket.query
    if mes:
        q = q.filter_by(assignee_id=current_user.id)
    if statut in STATUTS:
        q = q.filter_by(statut=statut)
    pag = q.order_by(Ticket.cree_le.desc(), Ticket.id.desc()).paginate(
        page=request.args.get("page", 1, type=int), per_page=40, error_out=False)
    return render_template("tickets.html", pag=pag, statuts=STATUTS, mes=mes, statut=statut,
                           args={k: v for k, v in request.args.items() if k != "page" and v},
                           users=utilisateurs_assignables(),
                           incidents=Incident.query.filter(Incident.statut != "cloture").order_by(Incident.id.desc()).all())


@bp.route("/creer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def creer():
    f = request.form
    titre = texte(f, "titre", 200)
    inc = db.session.get(Incident, entier(f.get("incident_id")) or 0)
    cible = utilisateur_assignable(entier(f.get("assignee_id")))
    if not titre:
        flash("Le titre est obligatoire.", "warning")
    elif (f.get("incident_id") and not inc) or (f.get("assignee_id") and not cible):
        flash("Incident ou utilisateur invalide.", "warning")
    else:
        t = Ticket(titre=titre, description=texte(f, "description") or None,
                   priorite=f.get("priorite") if f.get("priorite") in GRAVITES else "moyenne",
                   incident_id=inc.id if inc else None, assignee_id=cible.id if cible else None)
        db.session.add(t)
        if cible:
            notifier(cible.id, f"Ticket assigné : {titre}", "/tickets/?mes=1", "info", current_user)
        db.session.commit()
        journaliser("creation_ticket", "ticket", t.id, t.titre)
        flash("Ticket créé.", "success")
    return redirect(retour_sur("tickets.liste"))


@bp.route("/<int:tid>/statut", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def changer_statut(tid):
    t = db.get_or_404(Ticket, tid)
    nouveau = request.form.get("statut")
    if nouveau in STATUTS and nouveau != t.statut:
        ancien, t.statut = t.statut, nouveau
        journaliser("changement_statut", "ticket", tid, f"{STATUTS.get(ancien, ancien)} → {STATUTS[nouveau]}")
        flash(f"Ticket #{tid} : {STATUTS[nouveau].lower()}.", "success")
    return redirect(retour_sur("tickets.liste"))


@bp.route("/<int:tid>/supprimer", methods=["POST"])
@login_required
@roles_requis("responsable_soc")
def supprimer(tid):
    t = db.get_or_404(Ticket, tid)
    titre = t.titre
    db.session.delete(t)
    journaliser("suppression_ticket", "ticket", tid, titre)
    flash("Ticket supprimé.", "success")
    return redirect(url_for("tickets.liste"))
