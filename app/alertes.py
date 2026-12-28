from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from sqlalchemy import or_, case
from . import db, mitre
from .models import (Alerte, Incident, Evenement, IOC, User, GRAVITES, STATUTS_ALERTE, EDITEURS, CATEGORIES,
                     LIBELLE_STATUT_ALERTE, QUALIFIEES)
from .playbooks import categorie_probable
from .utils import (roles_requis, journaliser, utilisateurs_assignables, utilisateur_assignable, entier, entiers,
                    texte, contient, reponse_csv, retour_sur)
from .workflow import changer_statut_alerte, prendre_en_charge, notifier

bp = Blueprint("alertes", __name__, url_prefix="/alertes")
ORDRE_GRAVITE = case({g: i for i, g in enumerate(GRAVITES)}, value=Alerte.gravite, else_=-1)
TRIS = {"date": Alerte.horodatage, "gravite": ORDRE_GRAVITE, "source": Alerte.source_detection,
        "ip": Alerte.ip_concernee, "statut": Alerte.statut}


def _requete():
    a = request.args
    f = dict(gravite=a.get("gravite", ""), statut=a.get("statut", ""), q=a.get("q", "").strip(),
             date=a.get("date", "").strip(), source=a.get("source", ""), technique=a.get("technique", "").strip().upper(),
             mes=a.get("mes") == "1", tri=a.get("tri") if a.get("tri") in TRIS else "date",
             sens="asc" if a.get("sens") == "asc" else "desc")
    q = Alerte.query
    if f["gravite"]:
        q = q.filter_by(gravite=f["gravite"])
    if f["statut"] == "a_traiter":
        q = q.filter(Alerte.statut.in_(("nouvelle", "en_analyse")))
    elif f["statut"]:
        q = q.filter_by(statut=f["statut"])
    if f["source"]:
        q = q.filter_by(source_detection=f["source"])
    if f["technique"]:
        q = q.filter(or_(Alerte.technique_mitre == f["technique"], Alerte.technique_mitre.like(f["technique"][:5] + ".%")
                         if "." not in f["technique"] and mitre.RE_TECH.match(f["technique"]) else db.false()))
    if f["mes"]:
        q = q.filter_by(assignee_id=current_user.id)
    if f["q"]:
        q = q.filter(or_(contient(Alerte.ip_concernee, f["q"]), contient(Alerte.utilisateur_concerne, f["q"]),
                         contient(Alerte.description, f["q"]), Alerte.regle_id == f["q"]))
    if f["date"]:
        try:
            d = datetime.strptime(f["date"], "%Y-%m-%d")
            q = q.filter(Alerte.horodatage >= d, Alerte.horodatage < d + timedelta(days=1))
        except ValueError:
            flash("Format de date invalide (AAAA-MM-JJ).", "warning")
    col = TRIS[f["tri"]]
    return q.order_by(col.asc() if f["sens"] == "asc" else col.desc(), Alerte.id.desc()), f


def _incidents_ouverts():
    return Incident.query.filter(Incident.statut != "cloture").order_by(Incident.id.desc()).all()


@bp.route("/")
@login_required
def liste():
    q, f = _requete()
    pag = q.paginate(page=request.args.get("page", 1, type=int), per_page=50, error_out=False)
    sources = [s for (s,) in db.session.query(Alerte.source_detection).distinct().order_by(Alerte.source_detection) if s]
    return render_template("alertes.html", pag=pag, incidents=_incidents_ouverts(), sources=sources,
                           statuts=STATUTS_ALERTE, f=f, users=utilisateurs_assignables(),
                           args={k: v for k, v in request.args.items() if k != "page" and v})


@bp.route("/export.csv")
@login_required
def export():
    lignes = _requete()[0].limit(20000).all()
    journaliser("export_csv", "alerte", None, f"{len(lignes)} lignes")
    return reponse_csv("alertes.csv", ["Id", "Date UTC", "Source", "Règle", "Description", "IP", "Utilisateur", "Machine",
                                       "Gravité", "Statut", "MITRE", "Assignée à", "Décision"],
                       ([a.id, a.horodatage, a.source_detection, a.regle_id, a.description, a.ip_concernee,
                         a.utilisateur_concerne, a.equipement.nom if a.equipement else "", a.gravite,
                         LIBELLE_STATUT_ALERTE.get(a.statut, a.statut), a.technique_mitre,
                         a.assignee.nom_complet if a.assignee else "", a.decision] for a in lignes))


@bp.route("/<int:aid>")
@login_required
def detail(aid):
    a = db.get_or_404(Alerte, aid)
    precedents = autres = []
    if a.ip_concernee:
        precedents = (Evenement.query.filter_by(ip_source=a.ip_concernee)
                      .order_by(Evenement.horodatage.desc()).limit(20).all())
        autres = (Alerte.query.filter(Alerte.ip_concernee == a.ip_concernee, Alerte.id != a.id)
                  .order_by(Alerte.horodatage.desc()).limit(10).all())
    ioc_ip = IOC.query.filter_by(valeur=a.ip_concernee).first() if a.ip_concernee else None
    return render_template("alerte_detail.html", a=a, precedents=precedents, autres=autres, ioc_ip=ioc_ip,
                           incidents=_incidents_ouverts(), statuts=STATUTS_ALERTE, users=utilisateurs_assignables(),
                           l2=User.query.filter_by(role="analyste_l2", actif=True).all(),
                           suggestion=None if a.technique_mitre else mitre.suggerer(a.description))


@bp.route("/<int:aid>/qualifier", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def qualifier(aid):
    a = db.get_or_404(Alerte, aid)
    f = request.form
    retour = redirect(url_for("alertes.detail", aid=a.id))
    try:
        technique = mitre.normaliser(f.get("technique_mitre"))
    except ValueError as e:
        flash(str(e), "warning")
        return retour
    statut = f.get("statut") if f.get("statut") in STATUTS_ALERTE else a.statut
    analyse, decision = texte(f, "analyse") or None, texte(f, "decision") or None
    if statut == "faux_positif" and not (analyse or decision):
        flash("Justifiez le faux positif dans l'analyse ou la décision.", "warning")
        return retour
    assignee = None
    if f.get("assignee_id"):
        assignee = utilisateur_assignable(entier(f["assignee_id"]))
        if not assignee:
            flash("Utilisateur invalide (inexistant, désactivé ou administrateur).", "warning")
            return retour
    if f.get("gravite") in GRAVITES:
        a.gravite = f["gravite"]
    if assignee and assignee.id != a.assignee_id:
        notifier(assignee.id, f"Alerte #{a.id} assignée : {a.description}", f"/alertes/{a.id}", "alerte", current_user)
    a.technique_mitre, a.analyse, a.decision = technique, analyse, decision
    a.assignee_id = assignee.id if assignee else None
    changer_statut_alerte(a, statut, current_user)
    db.session.commit()
    journaliser("qualification_alerte", "alerte", a.id, f"statut={a.statut}, gravité={a.gravite}")
    flash("Fiche d'analyse enregistrée.", "success")
    return retour


@bp.route("/action-groupee", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def action_groupee():
    f = request.form
    alertes = Alerte.query.filter(Alerte.id.in_(entiers(f.getlist("alerte_ids")))).all()
    retour = redirect(retour_sur("alertes.liste"))
    act, note = f.get("action"), texte(f, "note", 1000)
    if not alertes:
        flash("Sélectionnez au moins une alerte.", "warning")
        return retour
    if act == "faux_positif" and not note:
        flash("Une justification est obligatoire pour classer des alertes en faux positif.", "warning")
        return retour
    if act == "assigner":
        cible = utilisateur_assignable(entier(f.get("assignee_id")))
        if not cible:
            flash("Choisissez un analyste.", "warning")
            return retour
        for a in alertes:
            prendre_en_charge(a, cible, current_user)
        notifier(cible.id, f"{len(alertes)} alerte(s) vous ont été assignées", "/alertes/?mes=1", "alerte", current_user)
        detail = f"assignation à {cible.username}"
    elif act in QUALIFIEES:
        for a in alertes:
            changer_statut_alerte(a, act, current_user)
            a.assignee_id = a.assignee_id or current_user.id
            if note:
                a.decision = note
        detail = f"statut={act}"
    else:
        flash("Action inconnue.", "danger")
        return retour
    db.session.commit()
    journaliser("action_groupee_alertes", "alerte", None, f"{detail} : {[a.id for a in alertes]}"[:1000])
    flash(f"{len(alertes)} alerte(s) mise(s) à jour.", "success")
    return retour


@bp.route("/creer-incident", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def creer_incident():
    alertes = (Alerte.query.filter(Alerte.id.in_(entiers(request.form.getlist("alerte_ids"))))
               .order_by(Alerte.horodatage).all())
    if not alertes:
        flash("Sélectionnez au moins une alerte.", "warning")
        return redirect(retour_sur("alertes.liste"))
    priorite = max((a.gravite for a in alertes), key=lambda g: GRAVITES.index(g) if g in GRAVITES else 0)
    pire = next(a for a in alertes if a.gravite == priorite)
    inc = Incident(titre=texte(request.form, "titre", 200) or f"Incident — {pire.description[:120]}",
                   description=pire.description, priorite=priorite, categorie=categorie_probable(alertes),
                   createur_id=current_user.id, assignee_id=current_user.id)
    inc.alertes = alertes
    for a in alertes:
        prendre_en_charge(a, a.assignee or current_user, current_user)
    db.session.add(inc)
    db.session.commit()
    journaliser("creation_incident", "incident", inc.id, f"alertes={[a.id for a in alertes]}")
    flash(f"Incident {inc.reference} créé à partir de {len(alertes)} alerte(s).", "success")
    return redirect(url_for("incidents.detail", iid=inc.id))


@bp.route("/associer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def associer():
    alertes = Alerte.query.filter(Alerte.id.in_(entiers(request.form.getlist("alerte_ids")))).all()
    inc = db.session.get(Incident, entier(request.form.get("incident_id")) or 0)
    if not inc or not alertes:
        flash("Sélectionnez des alertes et un incident.", "warning")
        return redirect(retour_sur("alertes.liste"))
    if inc.verrouille:
        flash("Cet incident est clôturé : rouvrez-le avant d'y associer des alertes.", "warning")
        return redirect(retour_sur("alertes.liste"))
    for a in alertes:
        if a not in inc.alertes:
            inc.alertes.append(a)
        prendre_en_charge(a, a.assignee or inc.assignee or current_user, current_user)
    db.session.commit()
    journaliser("association_alertes", "incident", inc.id, f"alertes={[a.id for a in alertes]}")
    flash(f"{len(alertes)} alerte(s) associée(s) à l'incident {inc.reference}.", "success")
    return redirect(url_for("incidents.detail", iid=inc.id))


@bp.route("/<int:aid>/promouvoir-ioc", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def promouvoir_ioc(aid):
    a = db.get_or_404(Alerte, aid)
    if not a.ip_concernee:
        flash("Aucune IP associée à cette alerte.", "warning")
        return redirect(url_for("alertes.detail", aid=aid))
    ioc = IOC.query.filter_by(valeur=a.ip_concernee).first()
    if not ioc:
        ioc = IOC(type="ip", valeur=a.ip_concernee, menace=a.description[:120], source=a.source_detection or "siem",
                  confiance=90, technique_mitre=a.technique_mitre,
                  tactique_mitre=mitre.tactique(a.technique_mitre) or None,
                  description=f"Promu depuis l'alerte #{a.id}")
        db.session.add(ioc)
    if ioc not in a.iocs:
        a.iocs.append(ioc)
    db.session.commit()
    journaliser("promotion_ioc_alerte", "alerte", a.id, a.ip_concernee)
    flash(f"IP {a.ip_concernee} enregistrée dans la base Threat Intelligence et liée à l'alerte.", "success")
    return redirect(url_for("alertes.detail", aid=aid))
