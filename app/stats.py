"""Indicateurs du tableau de bord (Module 1). Regroupements par date faits en Python pour rester
compatibles SQLite / PostgreSQL."""
from collections import Counter
from datetime import timedelta
from sqlalchemy import func
from . import db, sla
from .models import (Evenement, Alerte, Incident, Equipement, Ticket, User, GRAVITES, INCIDENTS_OUVERTS, LIBELLE_GRAVITE,
                     STATUTS_ALERTE, LIBELLE_STATUT_ALERTE)
from .temps import maintenant

A_TRAITER = ("nouvelle", "en_analyse")
ORDRE = {g: i for i, g in enumerate(GRAVITES)}


def _compte(modele, colonne):
    return dict(db.session.query(colonne, func.count(modele.id)).group_by(colonne).all())


def _charge():
    """Travail en cours par analyste."""
    alertes = dict(db.session.query(Alerte.assignee_id, func.count()).filter(Alerte.statut == "en_analyse")
                   .group_by(Alerte.assignee_id).all())
    incidents = dict(db.session.query(Incident.assignee_id, func.count()).filter(Incident.statut.in_(INCIDENTS_OUVERTS))
                     .group_by(Incident.assignee_id).all())
    lignes = [dict(user=u, alertes=alertes.get(u.id, 0), incidents=incidents.get(u.id, 0))
              for u in User.query.filter(User.actif.is_(True), User.role.in_(("analyste_l1", "analyste_l2")))]
    return sorted(lignes, key=lambda l: (-(l["alertes"] + l["incidents"]), l["user"].nom_complet))


def indicateurs(user=None, jours=14):
    now = maintenant()
    aujourdhui = now.replace(hour=0, minute=0, second=0, microsecond=0)
    par_gravite = _compte(Alerte, Alerte.gravite)
    par_statut = _compte(Alerte, Alerte.statut)
    inc = _compte(Incident, Incident.statut)
    etats = _compte(Equipement, Equipement.etat)

    # --- évolution par jour et par gravité, avec la période précédente pour comparaison
    debut = aujourdhui - timedelta(days=jours - 1)
    par_jour, avant = {g: Counter() for g in GRAVITES}, 0
    for h, g in db.session.query(Alerte.horodatage, Alerte.gravite).filter(Alerte.horodatage >= debut - timedelta(days=jours)):
        if h < debut:
            avant += 1
        elif g in par_jour:
            par_jour[g][h.date()] += 1
    dates = [(debut + timedelta(days=i)).date() for i in range(jours)]
    total = [sum(par_jour[g][d] for g in GRAVITES) for d in dates]

    # --- rythme horaire des événements sur 7 jours (jour × heure)
    chaleur = Counter((h.date(), h.hour) for (h,) in db.session.query(Evenement.horodatage)
                      .filter(Evenement.horodatage >= aujourdhui - timedelta(days=6)))
    jours7 = [(aujourdhui - timedelta(days=6 - i)).date() for i in range(7)]

    # --- machines suspectes et adresses les plus actives (7 jours)
    suspectes, ips = {}, Counter()
    for a in Alerte.query.filter(Alerte.horodatage >= now - timedelta(days=7)):
        if a.ip_concernee:
            ips[a.ip_concernee] += 1
        if a.statut not in A_TRAITER or not a.equipement_id:
            continue
        s = suspectes.setdefault(a.equipement_id, dict(equipement=a.equipement, nb=0, gravite="faible", derniere=a.horodatage))
        s["nb"] += 1
        s["derniere"] = max(s["derniere"], a.horodatage)
        if ORDRE.get(a.gravite, 0) > ORDRE[s["gravite"]]:
            s["gravite"] = a.gravite
    suspectes = sorted(suspectes.values(), key=lambda s: (ORDRE[s["gravite"]], s["nb"]), reverse=True)[:5]

    # --- délais cibles
    nouvelles = Alerte.query.filter_by(statut="nouvelle").all()
    en_retard = sum(1 for a in nouvelles if sla.alerte(a)["depasse"])
    ouverts = Incident.query.filter(Incident.statut.in_(INCIDENTS_OUVERTS)).all()
    recentes = Alerte.query.filter(Alerte.recue_le >= now - timedelta(days=30), Alerte.prise_en_charge_le.isnot(None)).all()
    delais = [(a.prise_en_charge_le - a.recue_le).total_seconds() / 60 for a in recentes if a.prise_en_charge_le >= a.recue_le]
    tenus = sum(1 for a in recentes if not sla.alerte(a)["depasse"])

    res = dict(
        nb_evenements=db.session.query(func.count(Evenement.id)).scalar(),
        evenements_24h=Evenement.query.filter(Evenement.horodatage >= now - timedelta(days=1)).count(),
        nb_alertes=sum(par_gravite.values()), nb_nouvelles=len(nouvelles),
        critiques_a_traiter=Alerte.query.filter(Alerte.gravite == "critique", Alerte.statut.in_(A_TRAITER)).count(),
        en_retard=en_retard, incidents_ouverts=len(ouverts),
        incidents_en_retard=sum(1 for i in ouverts if sla.incident(i)["depasse"]),
        incidents_resolus=inc.get("resolu", 0) + inc.get("cloture", 0),
        nb_supervisees=sum(n for e, n in etats.items() if e != "non_supervise"), nb_inactives=etats.get("inactif", 0),
        mtta_min=sum(delais) / len(delais) if delais else None,
        sla_pct=round(tenus / len(recentes) * 100) if recentes else None, nb_sla=len(recentes),
        total_periode=sum(total), total_avant=avant,
        variation=round((sum(total) - avant) / avant * 100) if avant else None,
        serie_total=total,
        evolution=dict(labels=[d.strftime("%d/%m") for d in dates], empile=True, unite="alertes",
                       series=[dict(nom=LIBELLE_GRAVITE[g], cle=g, valeurs=[par_jour[g][d] for d in dates]) for g in GRAVITES]),
        gravites=[dict(cle=g, nom=LIBELLE_GRAVITE[g], nb=par_gravite.get(g, 0)) for g in reversed(GRAVITES)],
        statuts=[dict(cle=s, nom=LIBELLE_STATUT_ALERTE[s], nb=par_statut.get(s, 0)) for s in STATUTS_ALERTE],
        chaleur=dict(lignes=[d.strftime("%d/%m") for d in jours7], colonnes=[f"{h:02d} h" for h in range(24)],
                     valeurs=[[chaleur[(d, h)] for h in range(24)] for d in jours7], unite="événements"),
        suspectes=suspectes, top_ips=ips.most_common(5), charge=_charge(),
        dernieres=Alerte.query.order_by(Alerte.horodatage.desc(), Alerte.id.desc()).limit(7).all(),
        incidents=sorted(ouverts, key=lambda i: (-ORDRE.get(i.priorite, 0), i.cree_le))[:5],
        etats={k: etats.get(k, 0) for k in ("actif", "inactif", "non_supervise")})
    if user is not None and user.role != "admin":
        res["mes"] = dict(
            alertes=Alerte.query.filter(Alerte.assignee_id == user.id, Alerte.statut.in_(A_TRAITER)).count(),
            incidents=Incident.query.filter(Incident.assignee_id == user.id, Incident.statut.in_(INCIDENTS_OUVERTS)).count(),
            tickets=Ticket.query.filter(Ticket.assignee_id == user.id, Ticket.statut != "termine").count())
    return res
