import re
from datetime import datetime, timedelta
from flask import Blueprint, render_template, redirect, url_for, request, flash
from flask_login import login_required, current_user
from sqlalchemy import func, text
from . import db
from .models import User, ROLES, Historique, Notification, JetonAPI
from .security import mot_de_passe_valide
from .utils import roles_requis, journaliser, texte, contient, entier, reponse_csv, retour_sur
from .stats import indicateurs
from .audit import ACTIONS, libelle_action

bp = Blueprint("main", __name__)


@bp.route("/")
@login_required
def tableau_de_bord():
    return render_template("dashboard.html", s=indicateurs(current_user))


# ------------------------------------------------------------------ utilisateurs
@bp.route("/utilisateurs")
@login_required
@roles_requis("admin")
def utilisateurs():
    return render_template("utilisateurs.html", users=User.query.order_by(User.id).all(), roles=ROLES)


def _identite(f, sauf=None):
    """Valide nom / e-mail / rôle. Retourne (valeurs, erreur)."""
    v = dict(nom_complet=texte(f, "nom_complet", 120), email=texte(f, "email", 120).lower(), role=f.get("role"))
    if v["role"] not in ROLES:
        return v, "Rôle invalide."
    if not v["nom_complet"]:
        return v, "Le nom complet est obligatoire."
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v["email"]):
        return v, "Adresse e-mail invalide."
    q = User.query.filter(func.lower(User.email) == v["email"])
    if sauf:
        q = q.filter(User.id != sauf)
    return v, "Cette adresse e-mail est déjà utilisée." if q.first() else None


@bp.route("/utilisateurs/creer", methods=["POST"])
@login_required
@roles_requis("admin")
def creer_utilisateur():
    f = request.form
    nom = texte(f, "username", 64)
    v, erreur = _identite(f)
    if not re.fullmatch(r"[A-Za-z0-9._-]{2,64}", nom):
        erreur = "Nom d'utilisateur : 2 caractères minimum, lettres, chiffres, point, tiret."
    elif User.query.filter(func.lower(User.username) == nom.lower()).first():
        erreur = "Ce nom d'utilisateur existe déjà."
    erreur = erreur or mot_de_passe_valide(f.get("password"))
    if erreur:
        flash(erreur, "danger")
        return redirect(url_for("main.utilisateurs"))
    u = User(username=nom, doit_changer_mdp=True, **v)
    u.set_password(f["password"])
    db.session.add(u)
    db.session.commit()
    journaliser("creation_utilisateur", "user", u.id, f"{u.username}, rôle={u.role}")
    flash(f"Compte « {u.username} » créé. Le mot de passe devra être changé à la première connexion.", "success")
    return redirect(url_for("main.utilisateurs"))


def _dernier_admin(u):
    return u.role == "admin" and u.actif and User.query.filter_by(role="admin", actif=True).count() == 1


@bp.route("/utilisateurs/<int:uid>/modifier", methods=["POST"])
@login_required
@roles_requis("admin")
def modifier_utilisateur(uid):
    u = db.get_or_404(User, uid)
    v, erreur = _identite(request.form, sauf=uid)
    if not erreur and v["role"] != "admin" and _dernier_admin(u):
        erreur = "Impossible : c'est le dernier administrateur actif."
    if erreur:
        flash(erreur, "danger")
        return redirect(url_for("main.utilisateurs"))
    ancien = u.role
    u.nom_complet, u.email, u.role = v["nom_complet"], v["email"], v["role"]
    if ancien != u.role and u.id != current_user.id:
        u.invalider_sessions()
    journaliser("modification_utilisateur", "user", u.id,
                f"{u.username}" + (f", rôle : {ancien} → {u.role}" if ancien != u.role else ""))
    flash("Compte mis à jour.", "success")
    return redirect(url_for("main.utilisateurs"))


@bp.route("/utilisateurs/<int:uid>/basculer", methods=["POST"])
@login_required
@roles_requis("admin")
def basculer_utilisateur(uid):
    u = db.get_or_404(User, uid)
    if u.id == current_user.id:
        flash("Vous ne pouvez pas désactiver votre propre compte.", "warning")
    else:
        u.actif = not u.actif
        u.invalider_sessions()
        if not u.actif:
            JetonAPI.query.filter_by(user_id=u.id).delete()
        db.session.commit()
        journaliser("activation_utilisateur" if u.actif else "desactivation_utilisateur", "user", u.id, u.username)
        flash(f"Compte « {u.username} » {'activé' if u.actif else 'désactivé'}.", "success")
    return redirect(url_for("main.utilisateurs"))


@bp.route("/utilisateurs/<int:uid>/reinitialiser", methods=["POST"])
@login_required
@roles_requis("admin")
def reinitialiser_utilisateur(uid):
    """Nouveau mot de passe provisoire ; la 2FA est retirée (téléphone perdu)."""
    u = db.get_or_404(User, uid)
    erreur = mot_de_passe_valide(request.form.get("password"))
    if u.id == current_user.id:
        erreur = "Pour votre compte, passez par « Mon profil »."
    if erreur:
        flash(erreur, "danger")
        return redirect(url_for("main.utilisateurs"))
    u.set_password(request.form["password"])
    u.doit_changer_mdp = True
    if u.totp_actif:
        u.totp_actif, u.totp_secret = False, None
        journaliser("reinitialisation_2fa", "user", u.id, u.username)
    journaliser("reinitialisation_mot_de_passe", "user", u.id, u.username)
    flash(f"Mot de passe provisoire défini pour « {u.username} » : il devra le changer à la prochaine connexion.", "success")
    return redirect(url_for("main.utilisateurs"))


# --------------------------------------------------------------------- audit
def _requete_audit():
    a = request.args
    f = dict(action=a.get("action", ""), utilisateur=a.get("utilisateur", ""), q=a.get("q", "").strip(),
             debut=a.get("debut", ""), fin=a.get("fin", ""))
    q = Historique.query
    if f["action"]:
        q = q.filter(Historique.action == f["action"])
    if entier(f["utilisateur"]):
        q = q.filter(Historique.utilisateur_id == entier(f["utilisateur"]))
    if f["q"]:
        q = q.filter(contient(Historique.details, f["q"]))
    for champ, op in (("debut", 0), ("fin", 1)):
        try:
            d = datetime.strptime(f[champ], "%Y-%m-%d") + timedelta(days=op)
        except ValueError:
            continue
        q = q.filter(Historique.horodatage < d if op else Historique.horodatage >= d)
    return q.order_by(Historique.horodatage.desc(), Historique.id.desc()), f


@bp.route("/historique")
@login_required
@roles_requis("admin", "responsable_soc")
def historique():
    q, f = _requete_audit()
    presentes = sorted((c for (c,) in db.session.query(Historique.action).distinct()), key=libelle_action)
    return render_template("historique.html", f=f, actions=presentes, users=User.query.order_by(User.username).all(),
                           pag=q.paginate(page=request.args.get("page", 1, type=int), per_page=50, error_out=False),
                           args={k: v for k, v in request.args.items() if k != "page" and v})


@bp.route("/historique/export.csv")
@login_required
@roles_requis("admin", "responsable_soc")
def historique_csv():
    q, _ = _requete_audit()
    lignes = q.limit(20000).all()
    journaliser("export_csv", "historique", None, f"{len(lignes)} lignes")
    return reponse_csv("audit.csv", ["Date UTC", "Utilisateur", "Action", "Objet", "Id", "Détails", "IP"],
                       ([h.horodatage, h.utilisateur.username if h.utilisateur else "", ACTIONS.get(h.action, h.action),
                         h.objet, h.objet_id, h.details, h.ip] for h in lignes))


# -------------------------------------------------------------- notifications
@bp.route("/notifications")
@login_required
def notifications():
    q = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.cree_le.desc(), Notification.id.desc())
    return render_template("notifications.html", args={},
                           pag=q.paginate(page=request.args.get("page", 1, type=int), per_page=30, error_out=False))


@bp.route("/notifications/<int:nid>")
@login_required
def ouvrir_notification(nid):
    n = Notification.query.filter_by(id=nid, user_id=current_user.id).first_or_404()
    n.lue = True
    db.session.commit()
    return redirect(n.lien or url_for("main.notifications"))


@bp.route("/notifications/lues", methods=["POST"])
@login_required
def tout_lire():
    Notification.query.filter_by(user_id=current_user.id, lue=False).update({"lue": True})
    db.session.commit()
    return redirect(retour_sur("main.notifications"))


@bp.route("/health")
def health():
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        db.session.rollback()
        return {"status": "erreur", "service": "SOC", "base": "injoignable"}, 503
    return {"status": "ok", "service": "SOC"}, 200
