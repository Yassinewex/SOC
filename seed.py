"""Crée les comptes. Peut être relancé sans risque : un compte existant n'est jamais modifié.

  python seed.py                démonstration : admin, manager, l1, l2 (mot de passe affiché)
  python seed.py --production   un seul compte « admin » avec un mot de passe provisoire aléatoire
"""
import os
import secrets
import sys
from app import create_app, db
from app.models import User

DEMO = [("admin", "Admin Système", "admin@soc.local", "admin"),
        ("manager", "Sara Responsable", "manager@soc.local", "responsable_soc"),
        ("l1", "Youssef Analyste L1", "l1@soc.local", "analyste_l1"),
        ("l2", "Salma Analyste L2", "l2@soc.local", "analyste_l2")]


def creer(comptes, mot_de_passe, provisoire):
    crees = []
    for username, nom, email, role in comptes:
        if not User.query.filter_by(username=username).first():
            u = User(username=username, nom_complet=nom, email=email, role=role, doit_changer_mdp=provisoire)
            u.set_password(mot_de_passe)
            db.session.add(u)
            crees.append(username)
    db.session.commit()
    return crees


if __name__ == "__main__":
    production = "--production" in sys.argv
    with create_app().app_context():
        if production and User.query.filter_by(role="admin").first():
            sys.exit(print("Un administrateur existe déjà : aucun compte créé."))
        mdp = (os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12) + "7a") if production else "Soc@2026"
        crees = creer(DEMO[:1] if production else DEMO, mdp, production)
        print(f"Comptes créés : {', '.join(crees)} — mot de passe : {mdp}" if crees else "Comptes déjà présents.")
        if production:
            print("Ce mot de passe devra être changé à la première connexion.")
