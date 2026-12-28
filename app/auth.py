from urllib.parse import urlparse
from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app, session
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from . import db, totp
from .models import User
from .temps import maintenant
from .utils import journaliser
from .security import tentatives_restantes, noter_echec, effacer_echecs

bp = Blueprint("auth", __name__)
_LEURRE = generate_password_hash("compte-inexistant")


def _suite_sure(cible):
    """N'accepte que les redirections internes (évite l'open redirect via ?next=)."""
    if (cible and cible.startswith("/") and cible[1:2] not in ("/", "\\") and not urlparse(cible).netloc
            and not any(ord(c) < 32 for c in cible)):
        return cible
    return url_for("main.tableau_de_bord")


def _ouvrir(user, suite):
    session.clear()  # nouvel identifiant de session et nouveau jeton CSRF après authentification
    session.permanent = True
    login_user(user)
    user.derniere_connexion = maintenant()
    journaliser("connexion", "user", user.id, user_id=user.id)
    return redirect(_suite_sure(suite))


def _trop_de_tentatives(gabarit):
    flash("Trop de tentatives échouées : réessayez dans quelques minutes.", "danger")
    return render_template(gabarit), 429


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.tableau_de_bord"))
    if request.method == "POST":
        nom = request.form.get("username", "").replace("\x00", "").strip()[:64]
        cle = (request.remote_addr or "?", nom.lower())
        if tentatives_restantes(cle, current_app.config) <= 0:
            return _trop_de_tentatives("login.html")
        user = User.query.filter_by(username=nom).first()
        pwd = request.form.get("password", "")
        # même durée de calcul que le compte existe ou non : la réponse ne révèle pas les identifiants valides
        ok = user.check_password(pwd) if user else check_password_hash(_LEURRE, pwd)
        if user and user.actif and ok:
            if user.totp_actif:
                session["attente_2fa"] = dict(uid=user.id, suite=request.args.get("next"),
                                              expire=maintenant().timestamp() + 300)
                return redirect(url_for("auth.deuxieme_facteur"))
            effacer_echecs(cle)
            return _ouvrir(user, request.args.get("next"))
        noter_echec(cle)
        journaliser("echec_connexion", "user", user.id if user else None, nom, user_id=user.id if user else None)
        flash("Identifiants invalides ou compte désactivé.", "danger")
    return render_template("login.html")


@bp.route("/login/verification", methods=["GET", "POST"])
def deuxieme_facteur():
    attente = session.get("attente_2fa")
    user = db.session.get(User, attente["uid"]) if attente and attente["expire"] > maintenant().timestamp() else None
    if not user or not user.actif or not user.totp_actif:
        session.pop("attente_2fa", None)
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        cle = (request.remote_addr or "?", user.username.lower())
        if tentatives_restantes(cle, current_app.config) <= 0:
            return _trop_de_tentatives("login_2fa.html")
        pas = totp.verifier(user.totp_secret, request.form.get("code"), user.totp_dernier_pas)
        if pas:
            user.totp_dernier_pas = pas
            effacer_echecs(cle)
            return _ouvrir(user, attente.get("suite"))
        noter_echec(cle)
        journaliser("echec_connexion", "user", user.id, "code de vérification incorrect", user_id=user.id)
        flash("Code incorrect ou déjà utilisé.", "danger")
    return render_template("login_2fa.html")


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    journaliser("deconnexion", "user", current_user.id)
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))
