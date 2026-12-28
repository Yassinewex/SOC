"""API REST JSON. Authentification : session du navigateur, ou jeton « Authorization: Bearer soc_… » (Mon profil)."""
from datetime import timedelta
from functools import wraps
from flask import Blueprint, jsonify, request
from flask_login import current_user
from sqlalchemy import func
from . import db, mitre, sla
from .collecte import parse_iso
from .models import (Alerte, Incident, IOC, Equipement, Evenement, FluxReseau, Capture, Notification, STATUTS_ALERTE,
                     GRAVITES, EDITEURS, INCIDENTS_OUVERTS)
from .security import csrf_token
from .temps import maintenant
from .utils import journaliser
from .workflow import changer_statut_alerte, notifier_critiques

bp = Blueprint("api", __name__, url_prefix="/api")
INGESTION = ("admin", "analyste_l2", "responsable_soc")
MAX_LOT = 1000


def api_login(f=None, roles=None):
    def deco(fn):
        @wraps(fn)
        def w(*a, **k):
            if not current_user.is_authenticated:
                return jsonify(erreur="authentification requise"), 401
            if current_user.doit_changer_mdp:
                return jsonify(erreur="mot de passe provisoire à changer"), 403
            if roles and current_user.role not in roles:
                return jsonify(erreur="rôle insuffisant"), 403
            return fn(*a, **k)
        return w
    return deco(f) if f else deco


def _d(dt):
    return dt.isoformat(timespec="seconds") + "Z" if dt else None


def s_alerte(a):
    s = sla.alerte(a)
    return dict(id=a.id, horodatage=_d(a.horodatage), source=a.source_detection, regle=a.regle_id,
                description=a.description, ip=a.ip_concernee, utilisateur=a.utilisateur_concerne, gravite=a.gravite,
                statut=a.statut, mitre=a.technique_mitre, mitre_nom=mitre.nom(a.technique_mitre),
                equipement=a.equipement.nom if a.equipement else None,
                assignee=a.assignee.username if a.assignee else None, incidents=[i.id for i in a.incidents],
                iocs=[i.valeur for i in a.iocs], sla_depasse=s["depasse"] if s else None)


def s_incident(i):
    s = sla.incident(i)
    return dict(id=i.id, reference=i.reference, titre=i.titre, categorie=i.categorie, statut=i.statut,
                priorite=i.priorite, phase_nist=i.phase_nist, cree_le=_d(i.cree_le), resolu_le=_d(i.resolu_le),
                cloture_le=_d(i.cloture_le), assignee=i.assignee.username if i.assignee else None,
                responsable=i.responsable.username if i.responsable else None,
                alertes=[a.id for a in i.alertes], iocs=[x.valeur for x in i.iocs_associes],
                actions_nist=len(i.actions_nist), sla_echeance=_d(s["echeance"]), sla_depasse=s["depasse"])


def _pagination():
    limite = max(1, min(request.args.get("limit", 50, type=int), 500))
    return limite, max(0, min(request.args.get("offset", 0, type=int), 2**31))


@bp.route("/csrf")
@api_login
def jeton():
    return jsonify(csrf_token=csrf_token())


@bp.route("/me")
@api_login
def moi():
    return jsonify(id=current_user.id, username=current_user.username, role=current_user.role)


@bp.route("/stats")
@api_login
def stats():
    par_gravite = dict(db.session.query(Alerte.gravite, func.count()).group_by(Alerte.gravite).all())
    return jsonify(evenements=Evenement.query.count(), alertes=Alerte.query.count(),
                   alertes_par_gravite={g: par_gravite.get(g, 0) for g in GRAVITES},
                   alertes_nouvelles=Alerte.query.filter_by(statut="nouvelle").count(),
                   incidents_ouverts=Incident.query.filter(Incident.statut.in_(INCIDENTS_OUVERTS)).count(),
                   incidents_clotures=Incident.query.filter_by(statut="cloture").count(),
                   equipements=Equipement.query.count(), iocs=IOC.query.count(),
                   captures=Capture.query.count(), flux_suspects=FluxReseau.query.filter_by(suspect=True).count())


@bp.route("/direct")
@api_login
def direct():
    """État léger interrogé toutes les 20 s par l'interface : compteurs, notifications récentes, dernière alerte."""
    notes = (Notification.query.filter_by(user_id=current_user.id, lue=False)
             .order_by(Notification.id.desc()).limit(8).all())
    derniere = db.session.query(func.max(Alerte.id)).scalar() or 0
    return jsonify(nouvelles=Alerte.query.filter_by(statut="nouvelle").count(), derniere_alerte=derniere,
                   non_lues=Notification.query.filter_by(user_id=current_user.id, lue=False).count(),
                   notifications=[dict(id=n.id, titre=n.titre, niveau=n.niveau, date=_d(n.cree_le)) for n in notes])


@bp.route("/recherche")
@api_login
def recherche():
    from .recherche import chercher
    return jsonify(groupes=[dict(nom=n, resultats=r) for n, r in chercher(request.args.get("q", ""), 5)])


@bp.route("/alertes")
@api_login
def alertes():
    q = Alerte.query
    for champ in ("gravite", "statut"):
        if request.args.get(champ):
            q = q.filter(getattr(Alerte, champ) == request.args[champ])
    if request.args.get("ip"):
        q = q.filter(Alerte.ip_concernee == request.args["ip"])
    limite, decalage = _pagination()
    total = q.count()
    lignes = q.order_by(Alerte.horodatage.desc(), Alerte.id.desc()).offset(decalage).limit(limite).all()
    return jsonify(total=total, resultats=[s_alerte(a) for a in lignes])


def _champ(j, nom, maxi):
    v = j.get(nom)
    if v is None or isinstance(v, (dict, list)):
        return None
    return str(v).replace("\x00", "").strip()[:maxi] or None


def _date(j):
    dt = parse_iso(j.get("horodatage")) if j.get("horodatage") else maintenant()
    if not dt or dt > maintenant() + timedelta(days=1):
        raise ValueError("horodatage invalide (ISO 8601 attendu)")
    return dt


def _machine(j):
    nom = _champ(j, "equipement", 120)
    return Equipement.query.filter(func.lower(Equipement.nom) == nom.lower()).first() if nom else None


@bp.route("/alertes", methods=["POST"])
@api_login(roles=INGESTION)
def creer_alerte():
    """Réception d'une alerte externe : {description, gravite, ip, utilisateur, regle, mitre, equipement, horodatage}."""
    j = request.get_json(silent=True)
    if not isinstance(j, dict) or not _champ(j, "description", 4000):
        return jsonify(erreur="objet JSON avec « description » attendu"), 400
    if j.get("gravite", "moyenne") not in GRAVITES:
        return jsonify(erreur=f"gravite invalide (attendu : {', '.join(GRAVITES)})"), 400
    try:
        technique, dt = mitre.normaliser(_champ(j, "mitre", 20)), _date(j)
    except ValueError as e:
        return jsonify(erreur=str(e)), 400
    eq = _machine(j)
    a = Alerte(horodatage=dt, source_detection="api", description=_champ(j, "description", 4000),
               gravite=j.get("gravite", "moyenne"), ip_concernee=_champ(j, "ip", 45), regle_id=_champ(j, "regle", 40),
               utilisateur_concerne=_champ(j, "utilisateur", 80), technique_mitre=technique,
               equipement_id=eq.id if eq else None)
    db.session.add(a)
    notifier_critiques([a])
    db.session.commit()
    journaliser("api_creation_alerte", "alerte", a.id, a.description[:100])
    return jsonify(s_alerte(a)), 201


@bp.route("/alertes/<int:aid>")
@api_login
def alerte(aid):
    return jsonify(s_alerte(db.get_or_404(Alerte, aid)))


@bp.route("/alertes/<int:aid>/statut", methods=["POST"])
@api_login(roles=EDITEURS)
def alerte_statut(aid):
    a = db.get_or_404(Alerte, aid)
    j = request.get_json(silent=True)
    statut = j.get("statut") if isinstance(j, dict) else None
    if statut not in STATUTS_ALERTE:
        return jsonify(erreur=f"statut invalide (attendu : {', '.join(STATUTS_ALERTE)})"), 400
    justification = _champ(j, "justification", 1000)
    if statut == "faux_positif" and not (justification or a.analyse or a.decision):
        return jsonify(erreur="« justification » obligatoire pour un faux positif"), 400
    changer_statut_alerte(a, statut, current_user)
    a.assignee_id = a.assignee_id or current_user.id
    if justification:
        a.decision = justification
    db.session.commit()
    journaliser("api_statut_alerte", "alerte", a.id, f"statut={statut}")
    return jsonify(s_alerte(a))


@bp.route("/incidents")
@api_login
def incidents():
    q = Incident.query
    if request.args.get("statut"):
        q = q.filter_by(statut=request.args["statut"])
    limite, decalage = _pagination()
    return jsonify(total=q.count(), resultats=[s_incident(i) for i in
                   q.order_by(Incident.cree_le.desc(), Incident.id.desc()).offset(decalage).limit(limite).all()])


@bp.route("/incidents/<int:iid>")
@api_login
def incident(iid):
    return jsonify(s_incident(db.get_or_404(Incident, iid)))


@bp.route("/iocs")
@api_login
def iocs():
    return jsonify(resultats=[dict(id=i.id, type=i.type, valeur=i.valeur, menace=i.menace, source=i.source,
                                   confiance=i.confiance, mitre=i.technique_mitre, mitre_nom=mitre.nom(i.technique_mitre))
                              for i in IOC.query.order_by(IOC.id.desc()).all()])


@bp.route("/equipements")
@api_login
def equipements():
    return jsonify(resultats=[dict(id=e.id, nom=e.nom, ip=e.adresse_ip, systeme=e.systeme, etat=e.etat,
                                   criticite=e.criticite, derniere_communication=_d(e.derniere_communication))
                              for e in Equipement.query.order_by(Equipement.nom).all()])


@bp.route("/evenements")
@api_login
def evenements():
    q = Evenement.query
    for champ, col in (("ip", Evenement.ip_source), ("utilisateur", Evenement.utilisateur),
                       ("type", Evenement.type_evenement), ("source", Evenement.source)):
        if request.args.get(champ):
            q = q.filter(col == request.args[champ])
    limite, decalage = _pagination()
    return jsonify(total=q.count(), resultats=[dict(id=e.id, horodatage=_d(e.horodatage), source=e.source,
                   type=e.type_evenement, utilisateur=e.utilisateur, ip=e.ip_source, message=e.message,
                   equipement=e.equipement.nom if e.equipement else None)
                   for e in q.order_by(Evenement.horodatage.desc(), Evenement.id.desc()).offset(decalage).limit(limite).all()])


@bp.route("/evenements", methods=["POST"])
@api_login(roles=INGESTION)
def recevoir_evenements():
    """Réception d'événements : un objet ou une liste de {type, horodatage, utilisateur, ip, message, equipement}.
    Le moteur de corrélation est lancé sur le lot. Tout le lot est refusé si un élément est invalide."""
    j = request.get_json(silent=True)
    lot = j if isinstance(j, list) else [j]
    if not lot or len(lot) > MAX_LOT:
        return jsonify(erreur=f"1 à {MAX_LOT} événements par appel"), 400
    lignes = []
    for n, e in enumerate(lot):
        if not isinstance(e, dict) or not _champ(e, "type", 80):
            return jsonify(erreur=f"élément {n} : objet JSON avec « type » attendu"), 400
        try:
            dt = _date(e)
        except ValueError as err:
            return jsonify(erreur=f"élément {n} : {err}"), 400
        eq = _machine(e)
        lignes.append(Evenement(horodatage=dt, source="api", type_evenement=_champ(e, "type", 80),
                                utilisateur=_champ(e, "utilisateur", 80), ip_source=_champ(e, "ip", 45),
                                message=_champ(e, "message", 2000), equipement_id=eq.id if eq else None))
    db.session.add_all(lignes)
    db.session.commit()
    from .detection import executer
    bilan = executer(depuis=min(l.horodatage for l in lignes) - timedelta(days=1))
    journaliser("api_import_evenements", "evenement", None, f"{len(lignes)} événements")
    return jsonify(importes=len(lignes), alertes_creees=bilan), 201
