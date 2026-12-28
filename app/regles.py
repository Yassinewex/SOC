"""Règles de corrélation, couverture MITRE ATT&CK et état des connecteurs."""
from collections import Counter, defaultdict
from datetime import timedelta
from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from flask_login import login_required
from sqlalchemy import func
from . import db, detection, ids, mitre, misp_client, wazuh_client
from .models import RegleDetection, Alerte, Evenement, Historique, GRAVITES
from .temps import maintenant
from .utils import roles_requis, journaliser, entier

bp = Blueprint("regles", __name__)
GESTION = ("analyste_l2", "responsable_soc")


@bp.route("/regles")
@login_required
def liste():
    nb = dict(db.session.query(Alerte.regle_id, func.count()).filter(Alerte.source_detection == "correlation")
              .group_by(Alerte.regle_id).all())
    fp = dict(db.session.query(Alerte.regle_id, func.count())
              .filter(Alerte.source_detection == "correlation", Alerte.statut == "faux_positif")
              .group_by(Alerte.regle_id).all())
    return render_template("regles.html", regles=RegleDetection.query.order_by(RegleDetection.code).all(), nb=nb, fp=fp,
                           genres=detection.GENRES, essai=request.args.get("essai", type=int))


@bp.route("/regles/<int:rid>", methods=["POST"])
@login_required
@roles_requis(*GESTION)
def modifier(rid):
    r = db.get_or_404(RegleDetection, rid)
    f = request.form
    seuil, fenetre = entier(f.get("seuil")), entier(f.get("fenetre_min"))
    if r.genre in ("seuil", "distincts", "sequence", "ioc") and not (seuil and 1 <= seuil <= 10000):
        flash("Seuil invalide (1 à 10 000).", "warning")
        return redirect(url_for("regles.liste"))
    if r.genre in ("seuil", "distincts", "sequence") and not (fenetre and 1 <= fenetre <= 1440):
        flash("Fenêtre invalide (1 à 1 440 minutes).", "warning")
        return redirect(url_for("regles.liste"))
    r.seuil, r.fenetre_min = seuil or r.seuil, fenetre or r.fenetre_min
    if f.get("gravite") in GRAVITES:
        r.gravite = f["gravite"]
    r.actif = f.get("actif") == "1"
    db.session.commit()
    journaliser("modification_regle", "regle", r.id,
                f"{r.code} : seuil={r.seuil}, fenêtre={r.fenetre_min} min, gravité={r.gravite}, actif={r.actif}")
    flash(f"Règle {r.code} enregistrée.", "success")
    return redirect(url_for("regles.liste"))


@bp.route("/regles/executer", methods=["POST"])
@login_required
@roles_requis(*GESTION)
def executer():
    simulation = request.form.get("simulation") == "1"
    bilan = detection.executer(simulation=simulation)
    total = sum(bilan.values())
    detail = ", ".join(f"{k} : {v}" for k, v in sorted(bilan.items()))
    if simulation:
        flash(f"Simulation : {total} alerte(s) seraient créée(s)" + (f" ({detail})." if total else "."), "info")
    else:
        journaliser("execution_correlation", "regle", None, detail or "aucune alerte")
        flash(f"Moteur exécuté : {total} nouvelle(s) alerte(s)" + (f" ({detail})." if total else "."), "success")
    return redirect(url_for("regles.liste"))


@bp.route("/mitre")
@login_required
def matrice():
    jours = request.args.get("jours", 30, type=int)
    jours = jours if jours in (7, 30, 90, 365) else 30
    comptes = Counter()
    for t, n in (db.session.query(Alerte.technique_mitre, func.count())
                 .filter(Alerte.technique_mitre.isnot(None), Alerte.statut != "faux_positif",
                         Alerte.horodatage >= maintenant() - timedelta(days=jours)).group_by(Alerte.technique_mitre)):
        comptes[t] += n
    couverture = defaultdict(list)
    for r in RegleDetection.query.filter_by(actif=True):
        if r.technique_mitre:
            couverture[r.technique_mitre].append(r.code)
    hors = sorted(t for t in comptes if t not in mitre.TECHNIQUES)
    return render_template("mitre.html", matrice=mitre.matrice(), comptes=comptes, couverture=couverture, jours=jours,
                           maxi=max(comptes.values(), default=0), hors=hors,
                           nb_couvertes=len([t for t in mitre.TECHNIQUES if t in couverture or t in comptes]),
                           nb_total=len(mitre.TECHNIQUES))


@bp.route("/connecteurs")
@login_required
@roles_requis("admin", "analyste_l2", "responsable_soc")
def connecteurs():
    cfg = current_app.config
    w = wazuh_client.configure(cfg)
    derniere = (Historique.query.filter_by(action="synchronisation_wazuh").order_by(Historique.id.desc()).first())
    etats = [
        dict(nom="Wazuh — agents", ok=w["api"], detail="API du manager, port 55000", var="WAZUH_API_URL"),
        dict(nom="Wazuh — alertes", ok=w["indexeur"], detail="Indexeur OpenSearch, port 9200", var="WAZUH_INDEXER_URL"),
        dict(nom="MISP", ok=misp_client.mode(cfg) == "reel", detail="Recherche d'IOC ; jeu de démonstration local tant que non configuré",
             var="MISP_URL, MISP_KEY"),
        dict(nom="Suricata", ok=ids.suricata_disponible(), detail="Rejeu des captures PCAP dans l'IDS", var="installer suricata"),
        dict(nom="TShark", ok=ids.tshark_disponible(), detail="Hiérarchie des protocoles", var="installer tshark"),
    ]
    sources = (db.session.query(Evenement.source, func.count(), func.max(Evenement.horodatage))
               .group_by(Evenement.source).order_by(func.count().desc()).all())
    return render_template("connecteurs.html", etats=etats, sources=sources, derniere=derniere, wazuh=any(w.values()))
