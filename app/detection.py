"""Moteur de corrélation : transforme les événements bruts en alertes selon des règles réglables dans l'interface.

Genres de règles
  seuil      N événements de la même IP dans la fenêtre                (force brute)
  distincts  N comptes différents visés par la même IP                 (password spraying)
  sequence   connexion réussie précédée de N échecs de la même IP      (compromission probable)
  evenement  tout événement du type indiqué                            (journal effacé, compte créé…)
  ioc        événement dont l'IP figure dans la base Threat Intelligence
Relancer le moteur sur les mêmes événements ne crée pas de doublon.
"""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import timedelta
from . import db
from .models import Alerte, Evenement, IOC, RegleDetection
from .temps import maintenant
from .workflow import notifier_critiques

ECHECS = "echec_authentification,utilisateur_inexistant"
GENRES = {"seuil": "Seuil d'événements", "distincts": "Comptes distincts visés", "sequence": "Succès après échecs",
          "evenement": "Événement isolé", "ioc": "Correspondance IOC"}
REGLES = [
    dict(code="SOC-001", nom="Force brute sur l'authentification", genre="seuil", types_evenement=ECHECS, seuil=5,
         fenetre_min=10, gravite="elevee", technique_mitre="T1110",
         description="Échecs d'authentification répétés depuis une même adresse IP."),
    dict(code="SOC-002", nom="Password spraying", genre="distincts", types_evenement=ECHECS, seuil=4, fenetre_min=15,
         gravite="elevee", technique_mitre="T1110.003",
         description="Une même adresse IP essaie plusieurs comptes différents."),
    dict(code="SOC-003", nom="Connexion réussie après force brute", genre="sequence", types_evenement=ECHECS, seuil=5,
         fenetre_min=60, gravite="critique", technique_mitre="T1078",
         description="Connexion acceptée depuis une IP qui vient d'accumuler les échecs : compte probablement compromis."),
    dict(code="SOC-004", nom="Journal d'audit effacé", genre="evenement", types_evenement="journal_efface",
         gravite="critique", technique_mitre="T1070.001",
         description="Effacement du journal de sécurité Windows (événement 1102)."),
    dict(code="SOC-005", nom="Compte utilisateur créé", genre="evenement", types_evenement="compte_cree",
         gravite="moyenne", technique_mitre="T1136", description="Création de compte (événement 4720) : à rapprocher d'une demande légitime."),
    dict(code="SOC-006", nom="Ajout à un groupe privilégié", genre="evenement", types_evenement="ajout_groupe_privilegie",
         gravite="elevee", technique_mitre="T1098", description="Événements 4728 / 4732."),
    dict(code="SOC-007", nom="Compte verrouillé", genre="evenement", types_evenement="compte_verrouille",
         gravite="moyenne", technique_mitre="T1110", description="Événement 4740."),
    dict(code="SOC-008", nom="Contact avec un indicateur connu", genre="ioc", types_evenement="", seuil=70,
         gravite="elevee", technique_mitre=None,
         description="IP présente dans la base Threat Intelligence. Le seuil est la confiance minimale de l'IOC (%)."),
]


def installer_regles():
    """Ajoute les règles manquantes sans toucher aux réglages existants."""
    connues = {c for (c,) in db.session.query(RegleDetection.code)}
    nouvelles = [RegleDetection(**r) for r in REGLES if r["code"] not in connues]
    if nouvelles:
        db.session.add_all(nouvelles)
        db.session.commit()


def _liste(valeurs, maxi=4):
    v = sorted({x for x in valeurs if x})
    return ", ".join(v[:maxi]) + (f" et {len(v) - maxi} autre(s)" if len(v) > maxi else "")


def _rafales(evts, fenetre, seuil, distincts):
    """Découpe des événements triés en rafales : (événements de la rafale, instant où le seuil est franchi).
    Fenêtre glissante : une seule passe, quel que soit le volume."""
    i, courant, instant, comptes = 0, [], None, Counter()
    for j, e in enumerate(evts):
        comptes[e.utilisateur] += bool(e.utilisateur)
        while e.horodatage - evts[i].horodatage > fenetre:
            u = evts[i].utilisateur
            comptes[u] -= bool(u)
            if comptes[u] <= 0:
                del comptes[u]
            i += 1
        if courant and e.horodatage - courant[-1].horodatage > fenetre:
            yield courant, instant
            courant, instant = [], None
        if (sum(1 for n in comptes.values() if n) if distincts else j - i + 1) >= seuil:
            if not courant:
                courant, instant = list(evts[i:j + 1]), e.horodatage
            else:
                courant.append(e)
        elif courant:
            courant.append(e)
    if courant:
        yield courant, instant


def _par_ip(evts):
    groupes = defaultdict(list)
    for e in evts:
        if e.ip_source:
            groupes[e.ip_source].append(e)
    return groupes


def _duree(evts):
    m = (evts[-1].horodatage - evts[0].horodatage).total_seconds() / 60
    return f"{m:.0f} min" if m >= 1 else "moins d'une minute"


def _detecter(regle, evts, iocs):
    """Produit des dict(cle, debut, fin, instant, description, ip, utilisateur, equipement_id, technique, gravite)."""
    fenetre = timedelta(minutes=max(1, regle.fenetre_min or 1))
    seuil = max(1, regle.seuil or 1)
    base = [e for e in evts if e.type_evenement in regle.types]
    if regle.genre in ("seuil", "distincts"):
        for ip, groupe in _par_ip(base).items():
            for r, instant in _rafales(groupe, fenetre, seuil, regle.genre == "distincts"):
                comptes = {e.utilisateur for e in r if e.utilisateur}
                quoi = (f"{len(r)} échecs" if regle.genre == "seuil" else f"{len(comptes)} comptes visés")
                yield dict(cle=ip, debut=r[0].horodatage, fin=r[-1].horodatage, instant=instant, ip=ip,
                           utilisateur=next(iter(comptes)) if len(comptes) == 1 else None,
                           equipement_id=r[-1].equipement_id,
                           description=f"{regle.nom} : {quoi} depuis {ip} en {_duree(r)} (comptes : {_liste(comptes) or '—'})")
    elif regle.genre == "sequence":
        echecs = {ip: [x.horodatage for x in g] for ip, g in _par_ip(base).items()}
        for e in evts:
            if e.type_evenement != "connexion_reussie" or not e.ip_source:
                continue
            dates = echecs.get(e.ip_source, [])
            avant = dates[bisect_left(dates, e.horodatage - fenetre):bisect_right(dates, e.horodatage)]
            if len(avant) >= seuil:
                yield dict(cle=f"{e.ip_source}|{e.utilisateur}", debut=avant[0], fin=e.horodatage,
                           instant=e.horodatage, ip=e.ip_source, utilisateur=e.utilisateur, equipement_id=e.equipement_id,
                           description=f"{regle.nom} : « {e.utilisateur} » connecté depuis {e.ip_source} après {len(avant)} échecs")
    elif regle.genre == "evenement":
        for e in base:
            yield dict(cle=f"{e.equipement_id}|{e.utilisateur}|{e.horodatage:%Y%m%d%H%M%S}", debut=e.horodatage,
                       fin=e.horodatage, instant=e.horodatage, ip=e.ip_source, utilisateur=e.utilisateur,
                       equipement_id=e.equipement_id,
                       description=f"{regle.nom} : {e.utilisateur or 'compte inconnu'}"
                                   + (f" sur {e.equipement.nom}" if e.equipement else ""))
    elif regle.genre == "ioc":
        # une alerte par IP et par jour ; les alertes importées portent déjà leur propre détection
        jours = defaultdict(list)
        for e in evts:
            ioc = iocs.get(e.ip_source)
            if ioc and ioc.confiance >= seuil and not e.type_evenement.startswith("alerte_"):
                jours[(e.ip_source, e.horodatage.date())].append(e)
        for (ip, jour), r in jours.items():
            ioc = iocs[ip]
            yield dict(cle=f"{ip}|{jour}", debut=r[0].horodatage, fin=r[-1].horodatage, instant=r[0].horodatage, ip=ip,
                       utilisateur=r[0].utilisateur, equipement_id=r[0].equipement_id, ioc=ioc,
                       technique=ioc.technique_mitre,
                       description=f"{regle.nom} : {len(r)} événement(s) avec {ip} — {ioc.menace or 'IOC ' + ioc.source}")


def executer(jours=365, simulation=False, depuis=None):
    """Évalue les règles actives sur les événements récents. Retourne {code: nombre d'alertes nouvelles}."""
    depuis = depuis or maintenant() - timedelta(days=jours)
    regles = RegleDetection.query.filter_by(actif=True).order_by(RegleDetection.code).all()
    if not regles:
        return {}
    types = {t for r in regles for t in r.types} | {"connexion_reussie"}
    q = Evenement.query.filter(Evenement.horodatage >= depuis)
    iocs = {i.valeur: i for i in IOC.query.filter_by(type="ip")}
    avec_ioc = iocs and any(r.genre == "ioc" for r in regles)
    condition = Evenement.type_evenement.in_(types)
    if avec_ioc:
        condition = condition | Evenement.ip_source.in_(list(iocs))
    evts = [e for e in q.filter(condition).order_by(Evenement.horodatage, Evenement.id) if e.type_evenement]
    deja = defaultdict(list)
    for a in Alerte.query.filter(Alerte.source_detection == "correlation"):
        deja[(a.regle_id, a.cle_correlation)].append(a.horodatage)
    bilan, creees = {}, []
    for r in regles:
        marge = timedelta(minutes=max(1, r.fenetre_min or 1))
        for d in _detecter(r, evts, iocs):
            cle = (r.code, d["cle"][:160])
            if any(d["debut"] - marge <= h <= d["fin"] + marge for h in deja[cle]):
                continue
            deja[cle].append(d["instant"])
            bilan[r.code] = bilan.get(r.code, 0) + 1
            if simulation:
                continue
            a = Alerte(horodatage=d["instant"], source_detection="correlation", regle_id=r.code,
                       description=d["description"], ip_concernee=d["ip"], utilisateur_concerne=d["utilisateur"],
                       gravite=r.gravite, technique_mitre=d.get("technique") or r.technique_mitre,
                       equipement_id=d["equipement_id"], cle_correlation=cle[1])
            if d.get("ioc"):
                a.iocs.append(d["ioc"])
            db.session.add(a)
            creees.append(a)
            r.dernier_declenchement = maintenant()
    if creees:
        notifier_critiques(creees)
    if not simulation:
        db.session.commit()
    return bilan
