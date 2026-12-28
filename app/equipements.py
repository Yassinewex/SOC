import ipaddress
import json
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required
from sqlalchemy import func
from . import db
from .models import Equipement, Evenement, Alerte, GRAVITES
from .utils import roles_requis, journaliser, texte, contient
from .collecte import importer_agents_wazuh

bp = Blueprint("equipements", __name__, url_prefix="/equipements")
ETATS = {"actif": "Actif", "inactif": "Inactif", "non_supervise": "Non supervisé"}


@bp.route("/")
@login_required
def liste():
    etat = request.args.get("etat", "")
    recherche = request.args.get("q", "").strip()
    q = Equipement.query
    if recherche:
        q = q.filter(contient(Equipement.nom, recherche) | contient(Equipement.adresse_ip, recherche))
    if etat in ETATS:
        q = q.filter_by(etat=etat)
    nb_evt = dict(db.session.query(Evenement.equipement_id, func.count(Evenement.id))
                  .group_by(Evenement.equipement_id).all())
    nb_alt = dict(db.session.query(Alerte.equipement_id, func.count(Alerte.id))
                  .group_by(Alerte.equipement_id).all())
    return render_template("equipements.html", equipements=q.order_by(Equipement.nom).all(),
                           etats=ETATS, etat=etat, q=recherche, nb_evt=nb_evt, nb_alt=nb_alt)


@bp.route("/<int:eid>")
@login_required
def detail(eid):
    eq = db.get_or_404(Equipement, eid)
    evenements = (Evenement.query.filter_by(equipement_id=eid)
                  .order_by(Evenement.horodatage.desc()).limit(50).all())
    alertes = (Alerte.query.filter_by(equipement_id=eid)
               .order_by(Alerte.horodatage.desc()).limit(20).all())
    dernier_evt = db.session.query(func.max(Evenement.horodatage)).filter_by(equipement_id=eid).scalar()
    return render_template("equipement_detail.html", eq=eq, evenements=evenements, alertes=alertes,
                           dernier_evt=dernier_evt, etats=ETATS)


@bp.route("/creer", methods=["POST"])
@login_required
@roles_requis("admin")
def creer():
    f = request.form
    nom, ip = texte(f, "nom", 120), texte(f, "adresse_ip", 45)
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        flash("Adresse IP invalide.", "danger")
        return redirect(url_for("equipements.liste"))
    if not nom:
        flash("Le nom de la machine est obligatoire.", "danger")
    elif Equipement.query.filter(func.lower(Equipement.nom) == nom.lower()).first():
        flash("Un équipement porte déjà ce nom.", "danger")
    else:
        eq = Equipement(nom=nom, adresse_ip=ip, systeme=texte(f, "systeme", 80) or None,
                        criticite=f.get("criticite") if f.get("criticite") in GRAVITES else "moyenne",
                        proprietaire=texte(f, "proprietaire", 120) or None,
                        etat=f.get("etat") if f.get("etat") in ETATS else "actif",
                        agent_wazuh_id=texte(f, "agent_wazuh_id", 20) or None)
        db.session.add(eq)
        db.session.commit()
        journaliser("creation_equipement", "equipement", eq.id, f"{eq.nom} ({eq.adresse_ip})")
        flash("Équipement ajouté.", "success")
    return redirect(url_for("equipements.liste"))


@bp.route("/<int:eid>/modifier", methods=["POST"])
@login_required
@roles_requis("admin")
def modifier(eid):
    eq = db.get_or_404(Equipement, eid)
    f = request.form
    retour = redirect(url_for("equipements.detail", eid=eid))
    try:
        ip = str(ipaddress.ip_address(texte(f, "adresse_ip", 45)))
    except ValueError:
        flash("Adresse IP invalide.", "danger")
        return retour
    if f.get("etat") not in ETATS or f.get("criticite") not in GRAVITES:
        flash("État ou criticité invalide.", "danger")
        return retour
    if eq.etat != f["etat"]:
        journaliser("changement_etat_equipement", "equipement", eid, f"{ETATS.get(eq.etat, eq.etat)} → {ETATS[f['etat']]}")
    eq.adresse_ip, eq.etat, eq.criticite = ip, f["etat"], f["criticite"]
    eq.systeme, eq.proprietaire = texte(f, "systeme", 80) or None, texte(f, "proprietaire", 120) or None
    journaliser("modification_equipement", "equipement", eid, eq.nom)
    flash("Équipement mis à jour.", "success")
    return retour


@bp.route("/<int:eid>/supprimer", methods=["POST"])
@login_required
@roles_requis("admin")
def supprimer(eid):
    eq = db.get_or_404(Equipement, eid)
    # On conserve l'historique : événements et alertes sont détachés, pas supprimés.
    Evenement.query.filter_by(equipement_id=eid).update({"equipement_id": None})
    Alerte.query.filter_by(equipement_id=eid).update({"equipement_id": None})
    nom = eq.nom
    db.session.delete(eq)
    db.session.commit()
    journaliser("suppression_equipement", "equipement", eid, nom)
    flash(f"Équipement « {nom} » supprimé (événements et alertes conservés).", "success")
    return redirect(url_for("equipements.liste"))


@bp.route("/importer-agents", methods=["POST"])
@login_required
@roles_requis("admin")
def importer_agents():
    fichier = request.files.get("fichier")
    if not fichier or not fichier.filename:
        flash("Aucun fichier sélectionné.", "warning")
        return redirect(url_for("equipements.liste"))
    try:
        stats = importer_agents_wazuh(fichier.read().decode("utf-8", errors="replace"))
    except (ValueError, AttributeError):
        flash("Fichier JSON invalide : attendu l'export de GET /agents de l'API Wazuh.", "danger")
        return redirect(url_for("equipements.liste"))
    journaliser("import_agents_wazuh", "equipement", None, json.dumps(stats))
    flash(f"Agents Wazuh importés : {stats['crees']} créé(s), {stats['mis_a_jour']} mis à jour.", "success")
    return redirect(url_for("equipements.liste"))
