"""Compte personnel : mot de passe, double authentification, jetons d'API."""
import hashlib
import secrets
from flask import Blueprint, render_template, redirect, url_for, request, flash, session
from flask_login import login_required, current_user, login_user
from markupsafe import Markup
from . import db, totp
from .models import JetonAPI, Historique
from .security import mot_de_passe_valide
from .utils import journaliser, texte

bp = Blueprint("profil", __name__, url_prefix="/profil")


@bp.route("/")
@login_required
def page():
    qr = None
    if not current_user.totp_actif:
        secret = session.get("totp_secret") or totp.nouveau_secret()
        session["totp_secret"] = secret
        qr = dict(svg=Markup(totp.qr_svg(totp.uri(secret, current_user.username))), secret=secret)
    connexions = (Historique.query.filter(Historique.utilisateur_id == current_user.id,
                                          Historique.action.in_(("connexion", "echec_connexion")))
                  .order_by(Historique.horodatage.desc()).limit(8).all())
    return render_template("profil.html", qr=qr, connexions=connexions, nouveau_jeton=session.pop("nouveau_jeton", None),
                           jetons=JetonAPI.query.filter_by(user_id=current_user.id).order_by(JetonAPI.id.desc()).all())


@bp.route("/mot-de-passe", methods=["GET", "POST"])
@login_required
def mot_de_passe():
    if request.method == "POST":
        f = request.form
        nouveau = f.get("nouveau", "")
        if not current_user.check_password(f.get("actuel", "")):
            flash("Mot de passe actuel incorrect.", "danger")
        elif nouveau != f.get("confirmation"):
            flash("La confirmation ne correspond pas.", "danger")
        elif mot_de_passe_valide(nouveau):
            flash(mot_de_passe_valide(nouveau), "danger")
        elif nouveau == f.get("actuel"):
            flash("Le nouveau mot de passe doit être différent de l'ancien.", "danger")
        else:
            u = current_user._get_current_object()
            u.set_password(nouveau)  # ferme les autres sessions ouvertes
            u.doit_changer_mdp = False
            db.session.commit()
            login_user(u)
            journaliser("changement_mot_de_passe", "user", u.id)
            flash("Mot de passe modifié. Vos autres sessions ont été fermées.", "success")
            return redirect(url_for("main.tableau_de_bord"))
    return render_template("mot_de_passe.html")


@bp.route("/2fa/activer", methods=["POST"])
@login_required
def activer_2fa():
    secret = session.get("totp_secret")
    pas = totp.verifier(secret, request.form.get("code"))
    if current_user.totp_actif or not secret:
        return redirect(url_for("profil.page"))
    if not pas:
        flash("Code incorrect : vérifiez l'heure de votre téléphone et réessayez.", "danger")
        return redirect(url_for("profil.page") + "#securite")
    current_user.totp_secret, current_user.totp_actif, current_user.totp_dernier_pas = secret, True, pas
    session.pop("totp_secret", None)
    journaliser("activation_2fa", "user", current_user.id)
    flash("Double authentification activée.", "success")
    return redirect(url_for("profil.page"))


@bp.route("/2fa/desactiver", methods=["POST"])
@login_required
def desactiver_2fa():
    if not current_user.check_password(request.form.get("password", "")):
        flash("Mot de passe incorrect.", "danger")
    else:
        current_user.totp_secret, current_user.totp_actif = None, False
        journaliser("desactivation_2fa", "user", current_user.id)
        flash("Double authentification désactivée.", "success")
    return redirect(url_for("profil.page"))


@bp.route("/jetons", methods=["POST"])
@login_required
def creer_jeton():
    nom = texte(request.form, "nom", 80)
    if not nom:
        flash("Donnez un nom au jeton (ex. « script Wazuh »).", "warning")
        return redirect(url_for("profil.page"))
    clair = "soc_" + secrets.token_urlsafe(32)
    j = JetonAPI(nom=nom, empreinte=hashlib.sha256(clair.encode()).hexdigest(), prefixe=clair[:10],
                 user_id=current_user.id)
    db.session.add(j)
    db.session.commit()
    journaliser("creation_jeton_api", "jeton", j.id, nom)
    session["nouveau_jeton"] = clair
    return redirect(url_for("profil.page") + "#jetons")


@bp.route("/jetons/<int:jid>/revoquer", methods=["POST"])
@login_required
def revoquer_jeton(jid):
    j = JetonAPI.query.filter_by(id=jid, user_id=current_user.id).first_or_404()
    nom = j.nom
    db.session.delete(j)
    journaliser("revocation_jeton_api", "jeton", jid, nom)
    flash(f"Jeton « {nom} » révoqué.", "success")
    return redirect(url_for("profil.page") + "#jetons")
