"""Module 10 — Statistiques par analyste, MTTR, tableau de bord du responsable SOC
et rapports PDF.

Définitions (affichées dans l'interface pour éviter toute ambiguïté) :
- MTTR incident : moyenne de (clôture - création) sur les incidents clôturés dans la période.
- Délai de qualification d'une alerte : (dernière qualification « traitée » ou « faux positif »
  - horodatage de l'alerte), quel que soit l'écran utilisé (fiche, triage, action groupée, API).
- MTTA : moyenne de (prise en charge - réception) des alertes reçues dans la période.
- Respect du SLA : part des alertes prises en charge / incidents résolus dans le délai cible.
- Taux de faux positifs : faux positifs / alertes qualifiées (traitées + faux positifs).
"""
import io
from collections import Counter, defaultdict
from datetime import timedelta
from .temps import maintenant
from flask import Blueprint, render_template, request, send_file
from flask_login import login_required
from . import db, mitre, sla
from .models import (User, Alerte, IOC, Incident, ActionNIST, Historique, GRAVITES, ROLES, LIBELLE_GRAVITE, QUALIFIEES,
                     INCIDENTS_OUVERTS, CATEGORIES)
from .utils import roles_requis, journaliser
from .nist import PHASES_LIBELLES

bp = Blueprint("rapports", __name__, url_prefix="/rapports")

PERIODES = (7, 30, 90, 365)
PERIODE_DEFAUT = 30

def fmt_duree(heures):
    """12.5 -> '12 h 30 min' ; None -> '—'."""
    if heures is None:
        return "—"
    minutes = int(round(heures * 60))
    if minutes < 60:
        return f"{minutes} min"
    h, m = divmod(minutes, 60)
    if h >= 48:
        return f"{h // 24} j {h % 24} h" if h % 24 else f"{h // 24} j"
    return f"{h} h {m:02d} min" if m else f"{h} h"


def _moyenne_heures(durees):
    return (sum(d.total_seconds() for d in durees) / len(durees) / 3600) if durees else None


def _periode(valeur):
    try:
        v = int(valeur)
    except (TypeError, ValueError):
        return PERIODE_DEFAUT
    return v if v in PERIODES else PERIODE_DEFAUT


def _qualifications(debut):
    """aid -> (user_id, horodatage) de la dernière qualification finale. Journal d'audit pour les données
    antérieures à la colonne qualifiee_le, puis valeurs enregistrées sur l'alerte."""
    res = {}
    q = (Historique.query.filter_by(action="qualification_alerte", objet="alerte")
         .order_by(Historique.horodatage.asc()))
    for h in q:
        d = h.details or ""
        if h.objet_id and any(f"statut={s}" in d for s in QUALIFIEES):
            res[h.objet_id] = (h.utilisateur_id, h.horodatage)
        elif h.objet_id in res and "statut=" in d:  # requalifiée vers un autre statut
            del res[h.objet_id]
    for a in Alerte.query.filter(Alerte.horodatage >= debut, Alerte.qualifiee_le.isnot(None)):
        res[a.id] = (a.qualifiee_par_id, a.qualifiee_le)
    return res


def _sla(alertes, incidents):
    """(délai moyen de prise en charge en heures, bilan par gravité)."""
    prises, bilan = [], {g: dict(gravite=g, libelle=LIBELLE_GRAVITE[g], alertes=0, alertes_ok=0, incidents=0, incidents_ok=0)
                         for g in reversed(GRAVITES)}
    for a in alertes:
        etat = sla.alerte(a)
        if not etat or a.gravite not in bilan or not (etat["termine"] or etat["depasse"]):
            continue  # en cours et encore dans les temps : pas encore jugeable
        bilan[a.gravite]["alertes"] += 1
        bilan[a.gravite]["alertes_ok"] += not etat["depasse"]
        if a.prise_en_charge_le and a.recue_le and a.prise_en_charge_le >= a.recue_le:
            prises.append(a.prise_en_charge_le - a.recue_le)
    for i in incidents:
        etat = sla.incident(i)
        if i.priorite in bilan and (etat["termine"] or etat["depasse"]):
            bilan[i.priorite]["incidents"] += 1
            bilan[i.priorite]["incidents_ok"] += not etat["depasse"]
    cibles = sla.cibles()
    for g, b in bilan.items():
        b["cible_alerte_h"], b["cible_incident_h"] = cibles[g][0] / 60, cibles[g][1]
    return _moyenne_heures(prises), list(bilan.values())


def calculer(jours=PERIODE_DEFAUT):
    now = maintenant()
    debut = now - timedelta(days=jours)
    alertes = Alerte.query.filter(Alerte.horodatage >= debut).all()
    incidents_crees = Incident.query.filter(Incident.cree_le >= debut).all()
    clotures = Incident.query.filter(Incident.statut == "cloture", Incident.cloture_le.isnot(None),
                                     Incident.cloture_le >= debut).all()
    ouverts = Incident.query.filter(Incident.statut.in_(INCIDENTS_OUVERTS)).all()
    qual = _qualifications(debut)
    escalades = Counter(h.utilisateur_id for h in Historique.query.filter(
        Historique.action == "escalade", Historique.horodatage >= debut))

    # ---- alertes
    par_statut = Counter(a.statut for a in alertes)
    nb_qualifiees = par_statut["traitee"] + par_statut["faux_positif"]
    taux_fp = (par_statut["faux_positif"] / nb_qualifiees * 100) if nb_qualifiees else None

    # ---- par analyste
    lignes = {}

    def ligne(uid):
        if uid not in lignes:
            u = db.session.get(User, uid) if uid else None
            lignes[uid] = dict(user=u, nom=u.nom_complet if u else "Non attribué",
                               role=ROLES.get(u.role, u.role) if u else "—",
                               alertes_qualifiees=0, faux_positifs=0, delais=[],
                               incidents_en_cours=0, incidents_clotures=0, durees=[],
                               escalades=escalades.get(uid, 0))
        return lignes[uid]

    for u in User.query.filter(User.role.in_(("analyste_l1", "analyste_l2"))):
        ligne(u.id)  # les analystes inactifs sur la période apparaissent avec des zéros
    for a in alertes:
        if a.statut not in QUALIFIEES:
            continue
        uid, quand = qual.get(a.id, (a.assignee_id, None))
        l = ligne(uid)
        l["alertes_qualifiees"] += 1
        l["faux_positifs"] += a.statut == "faux_positif"
        if quand and quand >= a.horodatage:
            l["delais"].append(quand - a.horodatage)
    for i in ouverts:
        ligne(i.assignee_id)["incidents_en_cours"] += 1
    for i in clotures:
        l = ligne(i.assignee_id)
        l["incidents_clotures"] += 1
        l["durees"].append(i.cloture_le - i.cree_le)
    analystes = []
    for l in lignes.values():
        if l["user"] is None and not (l["alertes_qualifiees"] or l["incidents_en_cours"]
                                      or l["incidents_clotures"]):
            continue
        l["mttr_h"] = _moyenne_heures(l.pop("durees"))
        l["delai_qualif_h"] = _moyenne_heures(l.pop("delais"))
        l["taux_fp"] = (l["faux_positifs"] / l["alertes_qualifiees"] * 100
                        if l["alertes_qualifiees"] else None)
        analystes.append(l)
    analystes.sort(key=lambda l: (-l["incidents_clotures"], -l["alertes_qualifiees"], l["nom"]))

    # ---- MTTR global et par priorité
    mttr = _moyenne_heures([i.cloture_le - i.cree_le for i in clotures])
    par_priorite = []
    for g in reversed(GRAVITES):
        d = [i.cloture_le - i.cree_le for i in clotures if i.priorite == g]
        if d:
            par_priorite.append(dict(priorite=g, libelle=LIBELLE_GRAVITE[g], nb=len(d), mttr_h=_moyenne_heures(d)))

    # ---- types d'incidents (techniques MITRE des alertes liées)
    types = Counter()
    for i in incidents_crees:
        techs = {a.technique_mitre for a in i.alertes if a.technique_mitre}
        for t in (techs or {None}):
            types[t] += 1
    types_liste = [dict(code=t or "—", nom=mitre.nom(t) or ("Non classifié" if t is None else "—"), nb=n)
                   for t, n in types.most_common()]

    # ---- règles bruyantes, IP récurrentes
    regles_fp = Counter((a.regle_id or "—", a.description[:70]) for a in alertes
                        if a.statut == "faux_positif")
    top_regles_fp = [dict(regle=r, description=d, nb=n) for (r, d), n in regles_fp.most_common(5)]
    ips = Counter(a.ip_concernee for a in alertes if a.ip_concernee)
    top_ips = [dict(ip=ip, nb=n) for ip, n in ips.most_common(5)]

    # ---- mesures correctives réellement documentées (actions NIST validées)
    ids = {i.id for i in incidents_crees} | {i.id for i in clotures}
    mesures = []
    if ids:
        q = (ActionNIST.query.filter(ActionNIST.incident_id.in_(ids), ActionNIST.statut == "validee",
                                     ActionNIST.phase.in_(("confinement", "eradication_recuperation")))
             .order_by(ActionNIST.incident_id, ActionNIST.id).limit(20))
        mesures = [dict(incident=a.incident_id, phase=PHASES_LIBELLES.get(a.phase, a.phase),
                        description=a.description,
                        preuve=a.preuve or "") for a in q]

    mtta, bilan_sla = _sla(alertes, incidents_crees)
    juges = sum(b["alertes"] + b["incidents"] for b in bilan_sla)
    tenus = sum(b["alertes_ok"] + b["incidents_ok"] for b in bilan_sla)
    par_categorie = Counter(i.categorie or "autre" for i in incidents_crees)
    dates = [(debut + timedelta(days=k + 1)).date() for k in range(jours)]
    pas = 1 if jours <= 31 else 7 if jours <= 90 else 30
    volume = Counter(a.horodatage.date() for a in alertes)
    tranches = [dates[max(0, k - pas):k] for k in range(len(dates), 0, -pas)][::-1]

    data = dict(
        mtta_h=mtta, sla=bilan_sla, sla_pct=(tenus / juges * 100) if juges else None,
        categories=[dict(nom=CATEGORIES.get(c, c), nb=n) for c, n in par_categorie.most_common()],
        evolution=dict(labels=[t[0].strftime("%d/%m") for t in tranches], unite="alertes",
                       series=[dict(nom="Alertes", valeurs=[sum(volume[x] for x in t) for t in tranches])]),
        jours=jours, debut=debut, genere_le=now,
        nb_alertes=len(alertes), par_gravite=[sum(1 for a in alertes if a.gravite == g) for g in GRAVITES],
        gravites=[LIBELLE_GRAVITE[g] for g in GRAVITES], par_statut=par_statut, nb_qualifiees=nb_qualifiees,
        faux_positifs=par_statut["faux_positif"], taux_fp=taux_fp,
        nb_incidents_crees=len(incidents_crees), nb_clotures=len(clotures),
        nb_ouverts=len(ouverts), mttr_h=mttr, par_priorite=par_priorite,
        analystes=analystes, types=types_liste, top_regles_fp=top_regles_fp, top_ips=top_ips,
        mesures=mesures,
    )
    data["recommandations"] = recommandations(data)
    return data


def recommandations(d):
    """Suggestions déduites des chiffres de la période — à valider par le Responsable SOC."""
    r = []
    if d["taux_fp"] is not None and d["taux_fp"] >= 40 and d["nb_qualifiees"] >= 5:
        regle = f" (ex. règle {d['top_regles_fp'][0]['regle']})" if d["top_regles_fp"] else ""
        r.append(f"Taux de faux positifs élevé ({d['taux_fp']:.0f} %) : ajuster les règles de "
                 f"détection les plus bruyantes{regle}.")
    if d["mttr_h"] is not None and d["mttr_h"] > 24:
        r.append(f"MTTR supérieur à 24 h ({fmt_duree(d['mttr_h'])}) : revoir la charge, les "
                 "critères d'escalade L1/L2 et les procédures de confinement.")
    if d["sla_pct"] is not None and d["sla_pct"] < 80:
        r.append(f"Délais cibles respectés à {d['sla_pct']:.0f} % seulement : revoir la couverture des quarts "
                 "ou les seuils SLA.")
    if any(t["code"] == "T1110" and t["nb"] >= 2 for t in d["types"]):
        r.append("Plusieurs incidents de type Brute Force (T1110) : activer l'authentification "
                 "multifacteur, limiter les tentatives SSH (fail2ban) et restreindre l'accès SSH par IP.")
    if d["top_ips"] and d["top_ips"][0]["nb"] >= 3:
        ip = d["top_ips"][0]["ip"]
        connue = IOC.query.filter_by(type="ip", valeur=ip).first()
        r.append(f"L'adresse {ip} apparaît dans {d['top_ips'][0]['nb']} alertes : envisager son blocage"
                 + (" (déjà enregistrée comme IOC)." if connue else " et son enregistrement comme IOC."))
    non_traitees = d["par_statut"]["nouvelle"] + d["par_statut"]["en_analyse"]
    if non_traitees and d["nb_alertes"] and non_traitees / d["nb_alertes"] > 0.5:
        r.append(f"{non_traitees} alerte(s) sur {d['nb_alertes']} restent à qualifier : "
                 "renforcer la surveillance L1 ou répartir la file.")
    if d["nb_ouverts"] and not d["nb_clotures"]:
        r.append("Des incidents sont ouverts mais aucun n'a été clôturé sur la période : "
                 "vérifier la progression des plans NIST.")
    if not r:
        r.append("Aucun point d'attention automatique sur la période.")
    return r


# --------------------------------------------------------------------- routes
VOIR = ("responsable_soc", "admin")


@bp.route("/")
@login_required
@roles_requis(*VOIR)
def tableau():
    d = calculer(_periode(request.args.get("jours")))
    return render_template("rapports.html", d=d, periodes=PERIODES, fmt=fmt_duree)


@bp.route("/pdf")
@login_required
@roles_requis(*VOIR)
def pdf():
    from .pdf_report import rapport_global
    d = calculer(_periode(request.args.get("jours")))
    contenu = rapport_global(d)
    journaliser("generation_rapport", "rapport", None, f"global {d['jours']} j")
    nom = f"rapport_soc_{d['jours']}j_{maintenant():%Y%m%d}.pdf"
    return send_file(io.BytesIO(contenu), mimetype="application/pdf",
                     as_attachment=True, download_name=nom)
