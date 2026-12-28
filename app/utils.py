import csv
import io
from functools import wraps
from flask import abort, request, has_request_context, Response, url_for
from flask_login import current_user
from . import db
from .models import Historique, User


def roles_requis(*roles):
    """Restreint l'accès à une route aux rôles indiqués."""
    def decorateur(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.is_authenticated or current_user.role not in roles:
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorateur


def journaliser(action, objet=None, objet_id=None, details=None, user_id=None):
    uid = user_id if user_id is not None else (
        current_user.id if current_user and current_user.is_authenticated else None)
    db.session.add(Historique(utilisateur_id=uid, action=action, objet=objet, objet_id=objet_id, details=details,
                              ip=(request.remote_addr or "")[:45] if has_request_context() else None))
    db.session.commit()


def entier(valeur):
    """int() sans exception : None si vide, invalide ou hors des bornes d'un entier SQL."""
    try:
        n = int(valeur)
    except (TypeError, ValueError):
        return None
    return n if 0 <= n <= 2_147_483_647 else None


def entiers(valeurs):
    return [n for n in map(entier, valeurs) if n]


def texte(form, champ, maxi=4000):
    """Champ de formulaire nettoyé et borné (PostgreSQL refuse les dépassements de colonne et les octets nuls)."""
    return (form.get(champ) or "").replace("\x00", "").strip()[:maxi]


def motif_like(valeur):
    """Motif LIKE « contient », en neutralisant % et _ saisis par l'utilisateur (à utiliser avec escape='\\\\')."""
    v = valeur.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{v}%"


def contient(colonne, valeur):
    return colonne.ilike(motif_like(valeur), escape="\\")


def utilisateurs_assignables():
    return User.query.filter(User.actif.is_(True), User.role != "admin").order_by(User.nom_complet).all()


def utilisateur_assignable(uid):
    u = db.session.get(User, uid) if uid else None
    return u if (u and u.actif and u.role != "admin") else None


def retour_sur(defaut, **args):
    """Page précédente si elle appartient au site, sinon la route par défaut."""
    ref = request.referrer or ""
    return ref if ref.startswith(request.host_url) else url_for(defaut, **args)


def reponse_csv(nom, entetes, lignes):
    """Export CSV (UTF-8 avec BOM pour Excel). Les cellules qui commencent comme une formule sont neutralisées."""
    def cellule(v):
        s = "" if v is None else str(v)
        return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s
    tampon = io.StringIO()
    w = csv.writer(tampon, delimiter=";")
    w.writerow(entetes)
    for l in lignes:
        w.writerow([cellule(v) for v in l])
    return Response("\ufeff" + tampon.getvalue(), mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{nom}"'})
