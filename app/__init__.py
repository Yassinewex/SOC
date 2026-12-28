import hashlib
import os
from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, current_user
from markupsafe import Markup
from config import Config

db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = "auth.login"
login_manager.login_message = "Connectez-vous pour accéder à cette page."
login_manager.login_message_category = "info"

ERREURS = {
    400: ("Requête refusée", "La demande est incomplète ou la page a expiré."),
    403: ("Accès refusé", "Votre rôle ne permet pas d'accéder à cette page."),
    404: ("Page introuvable", "L'élément demandé n'existe pas ou a été supprimé."),
    405: ("Méthode non autorisée", "Cette adresse ne s'ouvre pas directement."),
    413: ("Fichier trop volumineux", "La taille maximale est de 50 Mo."),
    500: ("Erreur interne", "L'incident a été enregistré dans le journal du serveur."),
}


TYPES_EVENEMENT = {
    "echec_authentification": "Échec d'authentification", "connexion_reussie": "Connexion réussie", "deconnexion": "Déconnexion",
    "utilisateur_inexistant": "Utilisateur inexistant", "connexion_sortante": "Connexion sortante", "journal_efface": "Journal effacé",
    "compte_cree": "Compte créé", "compte_verrouille": "Compte verrouillé", "ajout_groupe_privilegie": "Ajout à un groupe privilégié",
    "processus_cree": "Processus créé", "sudo": "Commande sudo", "alerte_wazuh": "Alerte Wazuh"}


def _statiques(app):
    """Fichiers statiques gardés par le navigateur ; leur adresse change dès que le fichier change."""
    @app.url_defaults
    def _version(endpoint, valeurs):
        if endpoint == "static" and "v" not in valeurs:
            try:
                valeurs["v"] = int(os.path.getmtime(os.path.join(app.static_folder, valeurs["filename"])))
            except OSError:
                pass

    @app.after_request
    def _garder(reponse):
        if request.endpoint == "static" and request.args.get("v") and reponse.status_code in (200, 304):
            reponse.headers["Cache-Control"] = "private, max-age=31536000, immutable"
        return reponse


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    from .security import init_security, charger_cle_secrete
    if not app.config.get("TESTING"):
        charger_cle_secrete(app)
    if app.config.get("TRUST_PROXY"):
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    db.init_app(app)
    login_manager.init_app(app)
    _comptes()
    init_security(app)
    _modules(app)
    _gabarits(app)
    _erreurs(app)
    _statiques(app)

    @app.before_request
    def _mot_de_passe_a_changer():
        if (current_user.is_authenticated and current_user.doit_changer_mdp
                and request.endpoint not in ("profil.mot_de_passe", "auth.logout", "static", "main.health")):
            return redirect(url_for("profil.mot_de_passe"))

    with app.app_context():
        db.create_all()
        _migrer()
        from .detection import installer_regles
        installer_regles()
    return app


def _comptes():
    from .models import User, JetonAPI
    from .temps import maintenant

    @login_manager.user_loader
    def charger_utilisateur(identifiant):
        uid, _, version = identifiant.partition(":")
        u = db.session.get(User, int(uid)) if uid.isdigit() else None
        return u if u and u.actif and u.get_id() == f"{uid}:{version}" else None

    @login_manager.request_loader
    def charger_par_jeton(req):
        entete = req.headers.get("Authorization", "")
        if not req.path.startswith("/api/") or not entete.startswith("Bearer "):
            return None
        j = JetonAPI.query.filter_by(empreinte=hashlib.sha256(entete[7:].strip().encode()).hexdigest()).first()
        if not j or not j.user.actif:
            return None
        j.dernier_usage = maintenant()
        db.session.commit()
        return j.user


def _modules(app):
    from . import (auth, main, profil, alertes, triage, incidents, nist, tickets, rapports, equipements, logs, pcap,
                   threat_intel, scenarios, regles, recherche, passation, api)
    for m in (auth, main, profil, alertes, triage, incidents, nist, tickets, rapports, equipements, logs, pcap,
              threat_intel, scenarios, regles, recherche, passation, api):
        app.register_blueprint(m.bp)


def _gabarits(app):
    from . import mitre, sla
    from .models import (Notification, Alerte, GRAVITES, LIBELLE_GRAVITE, LIBELLE_STATUT_ALERTE,
                         LIBELLE_STATUT_INCIDENT, CATEGORIES, EDITEURS)
    from .rapports import fmt_duree
    from .audit import libelle_action

    def dt(d, forme="long"):
        """Date UTC dans une balise <time> : app.js peut l'afficher en heure locale."""
        if not d:
            return "—"
        f = {"long": "%d/%m/%Y %H:%M", "court": "%d/%m %H:%M", "sec": "%d/%m/%Y %H:%M:%S", "jour": "%d/%m/%Y"}[forme]
        return Markup('<time datetime="{}Z" data-forme="{}">{}</time>').format(
            d.isoformat(timespec="seconds"), forme, d.strftime(f))

    def nombre(n):
        return f"{n or 0:,}".replace(",", "\u202f")

    def duree_min(m):
        return fmt_duree(abs(m) / 60)

    def octets(n):
        n = float(n or 0)
        for u in ("o", "Ko", "Mo", "Go"):
            if n < 1024 or u == "Go":
                return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}".replace(".", ",")
            n /= 1024

    def type_evt(t):
        return TYPES_EVENEMENT.get(t) or (t or "—").replace("_", " ").capitalize()

    app.jinja_env.filters.update(type_evt=type_evt, dt=dt, nombre=nombre, duree_min=duree_min, duree=fmt_duree, octets=octets, action=libelle_action,
                                 mitre_libelle=mitre.libelle, mitre_nom=mitre.nom)
    app.jinja_env.globals.update(
        mitre_techniques=mitre.liste, sla_alerte=sla.alerte, sla_incident=sla.incident, GRAVITES=GRAVITES,
        LG=LIBELLE_GRAVITE, LSA=LIBELLE_STATUT_ALERTE, LSI=LIBELLE_STATUT_INCIDENT, CATEGORIES=CATEGORIES)

    @app.context_processor
    def _barre():
        if not current_user.is_authenticated:
            return {}
        return dict(nb_non_lues=Notification.query.filter_by(user_id=current_user.id, lue=False).count(),
                    nb_a_trier=Alerte.query.filter_by(statut="nouvelle").count(),
                    editeur=current_user.role in EDITEURS, chef=current_user.role == "responsable_soc",
                    admin=current_user.role == "admin", enqueteur=current_user.role in ("analyste_l2", "responsable_soc"),
                    ingestion=current_user.role in ("admin", "analyste_l2", "responsable_soc"))


def _erreurs(app):
    def gerer(e):
        code = getattr(e, "code", 500) or 500
        if code >= 500:
            db.session.rollback()
        titre, texte = ERREURS.get(code, ERREURS[500])
        detail = getattr(e, "description", "") if code == 400 else ""
        if request.path.startswith("/api/"):
            return jsonify(erreur=detail or titre.lower()), code
        if detail and not detail.startswith("The browser"):
            texte = detail
        return render_template("erreur.html", code=code, titre=titre, texte=texte), code
    for code in ERREURS:
        app.register_error_handler(code, gerer)


def _migrer():
    """Ajoute les colonnes apparues depuis la version précédente (create_all ne modifie pas les tables existantes)."""
    from sqlalchemy import inspect, text
    insp = inspect(db.engine)
    q = db.engine.dialect.identifier_preparer.quote
    ajouts = 0
    for table in db.metadata.sorted_tables:
        existantes = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name in existantes:
                continue
            db.session.execute(text(f"ALTER TABLE {q(table.name)} ADD COLUMN {q(col.name)} "
                                    f"{col.type.compile(db.engine.dialect)}"))
            if col.default is not None and col.default.is_scalar:
                db.session.execute(table.update().values({col.name: col.default.arg}))
            ajouts += 1
    if ajouts:
        # Les alertes déjà présentes gardent leur date de détection comme date de réception.
        db.session.execute(text("UPDATE alerte SET recue_le = horodatage WHERE recue_le IS NULL"))
        db.session.commit()
