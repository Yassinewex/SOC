"""Module 7 — triage et qualification des alertes (poste de travail de l'analyste L1)."""
from flask import Blueprint, render_template, request, flash, redirect
from flask_login import login_required, current_user
from sqlalchemy import case
from . import db, mitre
from .models import Alerte, User, GRAVITES, EDITEURS
from .utils import roles_requis, journaliser, entier, texte, retour_sur
from .workflow import changer_statut_alerte, prendre_en_charge, notifier

bp = Blueprint("triage", __name__, url_prefix="/triage")
ORDRE = case({g: i for i, g in enumerate(reversed(GRAVITES))}, value=Alerte.gravite, else_=9)


@bp.route("/")
@login_required
@roles_requis(*EDITEURS)
def file():
    # À gravité égale, la plus ancienne d'abord : c'est elle dont le délai expire en premier.
    q = Alerte.query.filter_by(statut="nouvelle")
    nouvelles = q.order_by(ORDRE, Alerte.recue_le, Alerte.id).limit(100).all()
    mes = (Alerte.query.filter(Alerte.assignee_id == current_user.id, Alerte.statut == "en_analyse")
           .order_by(ORDRE, Alerte.horodatage).all())
    return render_template("triage.html", nouvelles=nouvelles, total=q.count(), mes=mes,
                           l2=User.query.filter_by(role="analyste_l2", actif=True).order_by(User.nom_complet).all(),
                           suggestion=mitre.suggerer)


@bp.route("/<int:aid>/action", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def action(aid):
    a = db.get_or_404(Alerte, aid)
    f = request.form
    act, note = f.get("action"), texte(f, "analyse")
    retour = redirect(retour_sur("triage.file"))
    if not a.technique_mitre and act in ("prendre", "transferer"):
        a.technique_mitre = mitre.suggerer(a.description)
    if act == "prendre":
        if a.statut == "en_analyse" and a.assignee_id and a.assignee_id != current_user.id:
            flash(f"Alerte #{a.id} déjà prise en charge par {a.assignee.nom_complet}.", "warning")
            return retour
        prendre_en_charge(a, current_user, current_user)
        a.analyse = note or a.analyse
        audit = ("triage_prise_en_charge", None)
        message = f"Alerte #{a.id} prise en charge."
    elif act == "faux_positif":
        if not note:
            flash("Justifiez le faux positif dans le champ d'analyse.", "warning")
            return retour
        changer_statut_alerte(a, "faux_positif", current_user)
        a.analyse, a.decision, a.assignee_id = note, "Classée faux positif au triage", current_user.id
        audit = ("triage_faux_positif", note[:100])
        message = f"Alerte #{a.id} classée faux positif."
    elif act == "transferer":
        cible = db.session.get(User, entier(f.get("assignee_id")) or 0)
        if not cible or cible.role != "analyste_l2" or not cible.actif:
            flash("Choisissez un analyste L2 pour le transfert.", "warning")
            return retour
        prendre_en_charge(a, cible, current_user)
        a.analyse = note or a.analyse or "Transférée pour investigation approfondie."
        a.decision = f"Transférée à {cible.nom_complet} (L2) par {current_user.nom_complet}"
        notifier(cible.id, f"Alerte #{a.id} transférée par {current_user.nom_complet} : {a.description}",
                 f"/alertes/{a.id}", "alerte", current_user)
        audit = ("triage_transfert_l2", cible.username)
        message = f"Alerte #{a.id} transférée à {cible.nom_complet} (L2)."
    elif act == "traitee":
        changer_statut_alerte(a, "traitee", current_user)
        a.decision, a.assignee_id = note or "Traitée", a.assignee_id or current_user.id
        audit = ("triage_traitee", note[:100] or None)
        message = f"Alerte #{a.id} marquée traitée."
    else:
        flash("Action inconnue.", "danger")
        return retour
    db.session.commit()
    journaliser(audit[0], "alerte", a.id, audit[1])
    flash(message, "success")
    return retour
