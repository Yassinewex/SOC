"""Passation de quart : résumé écrit + photo automatique de la situation, avec accusé de réception."""
import json
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from . import db, sla
from .models import Passation, Alerte, Incident, EDITEURS, INCIDENTS_OUVERTS, GRAVITES
from .temps import maintenant
from .utils import roles_requis, journaliser, texte, utilisateurs_assignables, utilisateur_assignable, entier
from .workflow import notifier

bp = Blueprint("passation", __name__, url_prefix="/passation")
QUARTS = {"matin": "Matin (06 h – 14 h)", "apres_midi": "Après-midi (14 h – 22 h)", "nuit": "Nuit (22 h – 06 h)"}


def _situation():
    ouverts = Incident.query.filter(Incident.statut.in_(INCIDENTS_OUVERTS)).all()
    ouverts.sort(key=lambda i: (-GRAVITES.index(i.priorite) if i.priorite in GRAVITES else 0, i.cree_le))
    nouvelles = Alerte.query.filter_by(statut="nouvelle").all()
    return dict(
        nouvelles=len(nouvelles), critiques=sum(a.gravite == "critique" for a in nouvelles),
        en_analyse=Alerte.query.filter_by(statut="en_analyse").count(),
        hors_delai=sum(1 for a in nouvelles if (sla.alerte(a) or {}).get("depasse")),
        incidents=[dict(id=i.id, reference=i.reference, titre=i.titre, priorite=i.priorite, statut=i.statut,
                        assignee=i.assignee.nom_complet if i.assignee else None, depasse=sla.incident(i)["depasse"])
                   for i in ouverts[:20]], nb_incidents=len(ouverts))


@bp.route("/", methods=["GET", "POST"])
@login_required
@roles_requis(*EDITEURS)
def page():
    if request.method == "POST":
        f = request.form
        resume, quart = texte(f, "resume"), f.get("quart")
        cible = utilisateur_assignable(entier(f.get("destinataire_id")))
        if not resume or quart not in QUARTS or not cible or cible.id == current_user.id:
            flash("Indiquez le quart, un résumé et un collègue destinataire.", "warning")
            return redirect(url_for("passation.page"))
        p = Passation(quart=quart, auteur_id=current_user.id, destinataire_id=cible.id, resume=resume,
                      vigilance=texte(f, "vigilance") or None, instantane=json.dumps(_situation()))
        db.session.add(p)
        notifier(cible.id, f"Passation de quart de {current_user.nom_complet}", "/passation/", "alerte", current_user)
        db.session.commit()
        journaliser("passation", "passation", p.id, f"vers {cible.username}")
        flash("Passation enregistrée et transmise.", "success")
        return redirect(url_for("passation.page"))
    h = maintenant().hour
    pag = Passation.query.order_by(Passation.cree_le.desc(), Passation.id.desc()).paginate(
        page=request.args.get("page", 1, type=int), per_page=10, error_out=False)
    return render_template("passation.html", pag=pag, args={}, quarts=QUARTS, situation=_situation(),
                           photos={p.id: json.loads(p.instantane or "{}") for p in pag.items},
                           quart_actuel="matin" if 6 <= h < 14 else "apres_midi" if 14 <= h < 22 else "nuit",
                           users=[u for u in utilisateurs_assignables() if u.id != current_user.id])


@bp.route("/<int:pid>/accepter", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def accepter(pid):
    p = db.get_or_404(Passation, pid)
    if p.destinataire_id != current_user.id:
        flash("Seul le destinataire peut accepter cette passation.", "warning")
    elif not p.accusee_le:
        p.accusee_le = maintenant()
        notifier(p.auteur_id, f"{current_user.nom_complet} a accepté votre passation", "/passation/", "info", current_user)
        journaliser("accuse_passation", "passation", p.id)
        flash("Passation acceptée.", "success")
    return redirect(url_for("passation.page"))
