"""Transitions communes (interface, triage, API) : un seul endroit pose les horodatages dont dépendent les rapports."""
from . import db
from .models import Notification, User, QUALIFIEES
from .temps import maintenant


def changer_statut_alerte(a, statut, user):
    if statut == a.statut:
        return
    now = maintenant()
    if statut == "nouvelle":
        a.prise_en_charge_le = None
    elif a.prise_en_charge_le is None:
        a.prise_en_charge_le = now
    if statut in QUALIFIEES:
        a.qualifiee_le, a.qualifiee_par_id = now, user.id
    else:
        a.qualifiee_le = a.qualifiee_par_id = None
    a.statut = statut


def prendre_en_charge(a, assignee, user):
    changer_statut_alerte(a, "en_analyse", user)
    a.assignee_id = assignee.id


def notifier(user_id, titre, lien=None, niveau="info", auteur=None):
    """Ajoute une notification (sans commit). L'auteur d'une action n'est pas notifié de sa propre action."""
    if user_id and (auteur is None or auteur.id != user_id):
        db.session.add(Notification(user_id=user_id, titre=titre[:200], lien=lien, niveau=niveau))


def notifier_critiques(alertes):
    """Prévient les analystes L1 et le responsable qu'une ou plusieurs alertes critiques viennent d'arriver."""
    critiques = [a for a in alertes if a.gravite == "critique"]
    if not critiques:
        return
    db.session.flush()
    premiere = critiques[0]
    titre = (f"Alerte critique : {premiere.description}" if len(critiques) == 1
             else f"{len(critiques)} nouvelles alertes critiques à trier")
    lien = f"/alertes/{premiere.id}" if len(critiques) == 1 else "/triage/"
    for u in User.query.filter(User.actif.is_(True), User.role.in_(("analyste_l1", "responsable_soc"))):
        notifier(u.id, titre, lien, "critique")
