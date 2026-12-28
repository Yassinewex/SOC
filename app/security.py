"""Sécurité applicative : CSRF, en-têtes HTTP, politique de mot de passe, limitation des tentatives, clé secrète."""
import os
import re
import secrets
import time
from datetime import timedelta
from flask import session, request, abort
from flask.sessions import SecureCookieSessionInterface
from markupsafe import Markup
from . import db
from .temps import maintenant

SECRETS_PAR_DEFAUT = {"", "changez-moi-en-production", "socmanager-prod-secret-change-me"}
MAX_ECHECS_PAR_IP = 30  # tous comptes confondus : freine le « password spraying »
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; "
       "form-action 'self'; frame-ancestors 'none'")


def charger_cle_secrete(app):
    """SECRET_KEY de l'environnement, sinon clé aléatoire créée une fois et conservée dans instance/.

    Une clé publiée dans le code permettrait à n'importe qui de fabriquer une session administrateur."""
    if (app.config.get("SECRET_KEY") or "") not in SECRETS_PAR_DEFAUT:
        return
    os.makedirs(app.instance_path, exist_ok=True)
    chemin = os.path.join(app.instance_path, "secret_key")
    try:
        fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    for _ in range(20):  # un autre processus peut être en train d'écrire le fichier
        with open(chemin) as f:
            cle = f.read().strip()
        if len(cle) == 64:
            app.config["SECRET_KEY"] = cle
            return
        time.sleep(0.05)
    raise RuntimeError(f"{chemin} est invalide : supprimez-le ou définissez SECRET_KEY.")


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


def mot_de_passe_valide(pwd):
    """Retourne un message d'erreur, ou None si le mot de passe respecte la politique."""
    if len(pwd or "") < 10:
        return "Le mot de passe doit contenir au moins 10 caractères."
    if len(pwd) > 128:
        return "Le mot de passe est trop long (128 caractères maximum)."
    if not re.search(r"[A-Za-z]", pwd) or not re.search(r"\d", pwd):
        return "Le mot de passe doit contenir des lettres et des chiffres."
    return None


# ------------------------------------------------ limitation des tentatives (en base : commune à tous les processus)
def _modele():
    from .models import TentativeConnexion
    return TentativeConnexion


def tentatives_restantes(cle, cfg):
    T = _modele()
    ip, nom = cle[0], cle[1][:64]
    depuis = maintenant() - timedelta(seconds=cfg.get("LOGIN_WINDOW_SECONDS", 600))
    recentes = T.query.filter(T.ip == ip, T.horodatage >= depuis)
    if recentes.count() >= MAX_ECHECS_PAR_IP:
        return 0
    return cfg.get("LOGIN_MAX_ATTEMPTS", 5) - recentes.filter(T.username == nom).count()


def noter_echec(cle):
    T = _modele()
    T.query.filter(T.horodatage < maintenant() - timedelta(days=1)).delete()
    db.session.add(T(ip=cle[0], username=cle[1][:64]))
    db.session.commit()


def effacer_echecs(cle):
    T = _modele()
    T.query.filter_by(ip=cle[0], username=cle[1][:64]).delete()
    db.session.commit()


def reinitialiser_limites():
    _modele().query.delete()
    db.session.commit()


class _Sessions(SecureCookieSessionInterface):
    """L'actualisation automatique de l'écran ne prolonge pas la session : l'inactivité reste mesurée."""
    def should_set_cookie(self, app, session):
        return (session.modified or request.path != "/api/direct") and super().should_set_cookie(app, session)


def init_security(app):
    app.session_interface = _Sessions()
    app.jinja_env.globals["jeton"] = lambda: Markup('<input type="hidden" name="csrf_token" value="{}">').format(csrf_token())
    activer = os.environ.get("CSRF_ENABLED", "1") == "1" and not app.config.get("TESTING", False)
    app.config.setdefault("CSRF_ENABLED", activer)

    @app.context_processor
    def _contexte():
        return {"csrf_token": csrf_token}

    @app.before_request
    def _verifier_csrf():
        if not app.config["CSRF_ENABLED"] or request.method in ("GET", "HEAD", "OPTIONS"):
            return
        # Jeton d'API : un site tiers ne peut pas poser cet en-tête, il n'y a donc pas de risque CSRF.
        if request.path.startswith("/api/") and request.headers.get("Authorization", "").startswith("Bearer "):
            return
        attendu = session.get("_csrf")
        recu = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not attendu or not recu or not secrets.compare_digest(attendu.encode(), recu.encode()):
            abort(400, "Jeton de sécurité expiré : rechargez la page puis recommencez.")

    @app.after_request
    def _entetes(resp):
        h = resp.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "same-origin")
        h.setdefault("Content-Security-Policy", CSP)
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if app.config.get("SESSION_COOKIE_SECURE"):
            h.setdefault("Strict-Transport-Security", "max-age=31536000")
        if not request.path.startswith("/static/"):
            h.setdefault("Cache-Control", "no-store")  # données sensibles : rien dans le cache du navigateur
        return resp
