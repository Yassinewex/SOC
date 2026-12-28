"""Délais cibles (SLA) par gravité : prise en charge des alertes et résolution des incidents."""
from datetime import timedelta
from flask import current_app
from .temps import maintenant

# gravité -> (prise en charge d'une alerte en minutes, résolution d'un incident en heures)
DEFAUT = {"critique": (15, 4), "elevee": (60, 24), "moyenne": (240, 72), "faible": (1440, 168)}


def cibles():
    return current_app.config.get("SLA") or DEFAUT


def _etat(debut, limite, fin):
    """fin=None : compteur en cours. Retourne échéance, dépassement, minutes restantes et part de délai consommée."""
    echeance = debut + limite
    repere = fin or maintenant()
    reste = int((echeance - repere).total_seconds() // 60)
    pct = max(0, min(100, round((repere - debut) / limite * 100)))
    niveau = "depasse" if reste < 0 else ("proche" if pct >= 75 else "ok")
    return dict(echeance=echeance, depasse=reste < 0, reste_min=reste, pct=pct, niveau=niveau, termine=fin is not None)


def alerte(a):
    debut = a.recue_le or a.horodatage
    minutes = cibles().get(a.gravite, DEFAUT["moyenne"])[0]
    fin = a.prise_en_charge_le
    if fin is None and a.statut != "nouvelle":
        return None  # alerte ancienne, traitée avant la mise en place du suivi
    return _etat(debut, timedelta(minutes=minutes), fin)


def incident(i):
    heures = cibles().get(i.priorite, DEFAUT["moyenne"])[1]
    return _etat(i.cree_le, timedelta(hours=heures), i.resolu_le or i.cloture_le)
