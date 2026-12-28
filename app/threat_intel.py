import re
from flask import Blueprint, render_template, request, flash, redirect, url_for, current_app
from flask_login import login_required, current_user
from sqlalchemy import or_
from . import db, mitre, misp_client
from .models import IOC, Alerte, EDITEURS
from .utils import roles_requis, journaliser, texte, entier, contient, reponse_csv

bp = Blueprint("threat_intel", __name__, url_prefix="/iocs")
TYPES_IOC = {"ip": "Adresse IP", "domain": "Domaine", "hash": "Empreinte", "url": "URL"}


def _motif(valeur):
    """Valeur exacte dans un texte : 10.0.0.1 ne doit pas correspondre à 10.0.0.12 ni à 110.0.0.1."""
    return re.compile(r"(?<![\w.-])" + re.escape(valeur) + r"(?![\w-]|\.\w)", re.I)


def _alertes_correspondantes(ioc):
    motif = _motif(ioc.valeur)
    candidates = Alerte.query.filter(or_(Alerte.ip_concernee == ioc.valeur, contient(Alerte.description, ioc.valeur)))
    return [a for a in candidates if a.ip_concernee == ioc.valeur or motif.search(a.description or "")]


def _correler(ioc):
    nb = 0
    for a in _alertes_correspondantes(ioc):
        if ioc not in a.iocs:
            a.iocs.append(ioc)
            nb += 1
        if ioc.technique_mitre and not a.technique_mitre:
            a.technique_mitre = ioc.technique_mitre
    db.session.commit()
    return nb


def _requete():
    a = request.args
    f = dict(q=a.get("q", "").strip(), type=a.get("type", ""), source=a.get("source", ""))
    q = IOC.query
    if f["q"]:
        q = q.filter(or_(contient(IOC.valeur, f["q"]), contient(IOC.menace, f["q"]), contient(IOC.technique_mitre, f["q"])))
    if f["type"] in TYPES_IOC:
        q = q.filter_by(type=f["type"])
    if f["source"]:
        q = q.filter_by(source=f["source"])
    return q.order_by(IOC.cree_le.desc(), IOC.id.desc()), f


def _page(misp=None):
    q, f = _requete()
    pag = q.paginate(page=request.args.get("page", 1, type=int), per_page=40, error_out=False)
    return render_template("iocs.html", pag=pag, f=f, args={k: v for k, v in request.args.items() if k != "page" and v},
                           correspondances={i.id: len(_alertes_correspondantes(i)) for i in pag.items}, misp=misp,
                           types=TYPES_IOC, misp_mode=misp_client.mode(current_app.config),
                           sources=sorted({s for (s,) in db.session.query(IOC.source).distinct() if s}))


def _creer(f, source, technique, description):
    confiance = entier(f.get("confiance"))
    ioc = IOC(type=f["type"], valeur=texte(f, "valeur", 255), menace=(texte(f, "menace", 150) or texte(f, "evenement_info", 150) or None),
              source=source, confiance=min(100, confiance) if confiance is not None else 80, technique_mitre=technique,
              tactique_mitre=(texte(f, "tactique_mitre", 100) or mitre.tactique(technique) or None), description=description)
    db.session.add(ioc)
    db.session.commit()
    return ioc


@bp.route("/", methods=["GET", "POST"])
@login_required
def liste():
    if request.method == "GET":
        return _page()
    if current_user.role not in EDITEURS:
        flash("Les administrateurs ne peuvent pas ajouter d'IOC.", "warning")
        return redirect(url_for("threat_intel.liste"))
    f = request.form
    valeur = texte(f, "valeur", 255)
    try:
        technique = mitre.normaliser(f.get("technique_mitre"))
    except ValueError as e:
        flash(str(e), "warning")
        return _page()
    if f.get("type") not in TYPES_IOC or not valeur:
        flash("Type et valeur de l'IOC obligatoires.", "warning")
    elif IOC.query.filter_by(valeur=valeur).first():
        flash("Cet IOC existe déjà.", "warning")
    else:
        ioc = _creer(f, texte(f, "source", 40) or "manuel", technique, texte(f, "description") or None)
        nb = _correler(ioc)
        journaliser("ajout_ioc", "ioc", ioc.id, valeur)
        flash(f"IOC ajouté ; {nb} alerte(s) existante(s) corrélée(s).", "success")
    return redirect(url_for("threat_intel.liste"))


@bp.route("/export.csv")
@login_required
def export():
    lignes = _requete()[0].limit(20000).all()
    journaliser("export_csv", "ioc", None, f"{len(lignes)} lignes")
    return reponse_csv("iocs.csv", ["Type", "Valeur", "Menace", "Source", "Confiance", "MITRE", "Tactique", "Ajouté le (UTC)"],
                       ([i.type, i.valeur, i.menace, i.source, i.confiance, i.technique_mitre, i.tactique_mitre, i.cree_le]
                        for i in lignes))


@bp.route("/<int:iid>/correler", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def correler(iid):
    ioc = db.get_or_404(IOC, iid)
    nb = _correler(ioc)
    journaliser("correlation_ioc", "ioc", ioc.id, f"{nb} alertes liées")
    flash(f"Corrélation terminée : {nb} nouvelle(s) alerte(s) associée(s) à {ioc.valeur}.", "success")
    return redirect(url_for("threat_intel.liste"))


@bp.route("/<int:iid>/supprimer", methods=["POST"])
@login_required
@roles_requis("analyste_l2", "responsable_soc")
def supprimer(iid):
    ioc = db.get_or_404(IOC, iid)
    valeur = ioc.valeur
    ioc.alertes, ioc.incidents_lies = [], []
    db.session.delete(ioc)
    journaliser("suppression_ioc", "ioc", iid, valeur)
    flash(f"IOC {valeur} supprimé.", "success")
    return redirect(url_for("threat_intel.liste"))


@bp.route("/misp", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def misp_recherche():
    valeur = texte(request.form, "valeur", 255)
    try:
        resultats = misp_client.rechercher(valeur, current_app.config)
    except misp_client.MispErreur as e:
        flash(str(e), "danger")
        return redirect(url_for("threat_intel.liste"))
    for r in resultats:
        r["deja"] = IOC.query.filter_by(valeur=r["valeur"]).first() is not None
    journaliser("recherche_misp", "ioc", None, f"{valeur} → {len(resultats)} résultat(s)")
    return _page(misp=dict(valeur=valeur, resultats=resultats))


@bp.route("/misp/importer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def misp_importer():
    f = request.form
    valeur = texte(f, "valeur", 255)
    if not valeur or f.get("type") not in TYPES_IOC:
        flash("IOC MISP invalide.", "warning")
        return redirect(url_for("threat_intel.liste"))
    ioc = IOC.query.filter_by(valeur=valeur).first()
    if not ioc:
        try:
            technique = mitre.normaliser(f.get("technique"))
        except ValueError:
            technique = None
        ioc = _creer(f, "misp", technique,
                     f"MISP événement #{texte(f, 'evenement_id', 20)} — {texte(f, 'commentaire', 400)}")
        journaliser("import_ioc_misp", "ioc", ioc.id, valeur)
    nb = _correler(ioc)
    flash(f"IOC {valeur} importé depuis MISP ; {nb} alerte(s) corrélée(s).", "success")
    return redirect(url_for("threat_intel.liste"))
