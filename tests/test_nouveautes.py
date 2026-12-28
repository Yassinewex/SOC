"""Fonctions et protections ajoutées dans la version 3."""
import csv
import io
import os
import re
import time
from datetime import timedelta
import pytest
from flask import url_for
from app import db, detection, totp
from app.models import (Alerte, Capture, Equipement, Evenement, FluxReseau, Historique, Incident, IOC, Notification,
                        Passation, RegleDetection, Ticket, User)
from app.temps import maintenant

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def uid(nom):
    return User.query.filter_by(username=nom).first().id


def alerte(**k):
    a = Alerte(**{**dict(source_detection="wazuh", description="Test", gravite="elevee", ip_concernee="203.0.113.9"), **k})
    db.session.add(a)
    db.session.commit()
    return a


def echecs(ip, n, comptes=("root",), debut=None, pas=20):
    t = debut or maintenant() - timedelta(hours=1)
    for i in range(n):
        db.session.add(Evenement(horodatage=t + timedelta(seconds=i * pas), source="ssh", type_evenement="echec_authentification",
                                 utilisateur=comptes[i % len(comptes)], ip_source=ip))
    db.session.commit()
    return t + timedelta(seconds=n * pas)


# ------------------------------------------------------------------ toutes les pages, tous les rôles
@pytest.mark.parametrize("role", ["l1", "l2", "mgr", "adm"])
def test_aucune_page_en_erreur(app, connecte, role):
    from app.demo import charger_demo
    charger_demo()
    c = connecte(role)
    ids = dict(aid=Alerte.query.first().id, iid=Incident.query.filter(Incident.titre.like("Poste%")).first().id,
               eid=Equipement.query.first().id, cid=1, pid=1, nid=1)
    vues = 0
    for r in app.url_map.iter_rules():
        if "GET" not in r.methods or r.endpoint == "static":
            continue
        with app.test_request_context():
            url = url_for(r.endpoint, **{a: ids[a] for a in r.arguments})
        rep = c.get(url)
        assert rep.status_code in (200, 302, 403, 404), url
        if rep.status_code == 200 and rep.mimetype == "text/html":
            page = rep.get_data(as_text=True)
            vues += 1
            # La politique CSP interdit tout script ou style dans la page, et rien ne vient d'Internet
            assert not re.search(r"<script(?![^>]*(src=|application/json))", page), url
            assert not re.search(r"<style|\son(click|submit|change|load)=|javascript:", page), url
            assert not re.search(r'(src|href)="(https?:)?//', page), url
            for formulaire in re.findall(r'<form[^>]*method="post".*?</form>', page, re.S | re.I):
                assert 'name="csrf_token"' in formulaire, url
    assert vues >= 20


def test_page_inconnue_et_acces_refuse(app, connecte):
    c = connecte("l1")
    r = c.get("/nexistepas")
    assert r.status_code == 404 and "Revenir au tableau de bord" in r.get_data(as_text=True)
    assert c.get("/utilisateurs").status_code == 403
    assert app.test_client().get("/nexistepas").status_code == 404
    r = c.get("/api/alertes/9999")
    assert r.status_code == 404 and r.is_json


# ------------------------------------------------------------------ connexion et sessions
def test_deconnexion_par_post_uniquement(connecte):
    c = connecte("l1")
    assert c.get("/logout").status_code == 405
    c.post("/logout")
    assert c.get("/").status_code == 302


def test_blocage_apres_echecs(app):
    c = app.test_client()
    for _ in range(5):
        c.post("/login", data={"username": "l1", "password": "faux"})
    # Même avec le bon mot de passe et depuis un autre navigateur : le compteur est en base
    assert app.test_client().post("/login", data={"username": "l1", "password": "pw"}).status_code != 302


def test_double_authentification(app, connecte):
    c = connecte("l2")
    secret = re.search(r'class="secret"[^>]*>([A-Z2-7]+)<', c.get("/profil/").get_data(as_text=True)).group(1)
    c.post("/profil/2fa/activer", data={"code": "000000"})
    assert not db.session.get(User, uid("l2")).totp_actif
    c.post("/profil/2fa/activer", data={"code": totp.code(secret, int(time.time() // 30) - 1)})
    db.session.expire_all()
    assert db.session.get(User, uid("l2")).totp_actif
    n = app.test_client()
    r = n.post("/login", data={"username": "l2", "password": "pw"})
    assert r.status_code == 302 and "verification" in r.location
    assert n.get("/").status_code == 302                                    # le mot de passe seul ne suffit pas
    bon = totp.code(secret, int(time.time() // 30))
    assert n.post("/login/verification", data={"code": bon}).status_code == 302
    assert n.get("/").status_code == 200
    m = app.test_client()                                                    # un code déjà utilisé est refusé
    m.post("/login", data={"username": "l2", "password": "pw"})
    m.post("/login/verification", data={"code": bon})
    assert m.get("/").status_code == 302


def test_mot_de_passe_provisoire_et_sessions_fermees(app, connecte):
    adm, ancien = connecte("adm"), connecte("l1")
    adm.post(f"/utilisateurs/{uid('l1')}/reinitialiser", data={"password": "Provisoire2026"})
    db.session.expire_all()
    assert ancien.get("/").status_code == 302                                # session ouverte ailleurs : fermée
    c = app.test_client()
    c.post("/login", data={"username": "l1", "password": "Provisoire2026"})
    assert "mot-de-passe" in c.get("/alertes/").location                      # rien d'autre n'est accessible
    c.post("/profil/mot-de-passe", data={"actuel": "Provisoire2026", "nouveau": "MonSecret2026", "confirmation": "MonSecret2026"})
    db.session.expire_all()
    assert c.get("/alertes/").status_code == 200


def test_redirection_externe_refusee(app):
    for cible in ("https://pirate.example", "//pirate.example", "/\\pirate.example"):
        r = app.test_client().post("/login", query_string={"next": cible}, data={"username": "l1", "password": "pw"})
        assert "pirate" not in r.location


# ------------------------------------------------------------------ moteur de corrélation
def test_force_brute_puis_compromission(app):
    fin = echecs("203.0.113.9", 8)
    db.session.add(Evenement(horodatage=fin, source="ssh", type_evenement="connexion_reussie", utilisateur="root",
                             ip_source="203.0.113.9"))
    db.session.commit()
    bilan = detection.executer()
    assert bilan.get("SOC-001") == 1 and bilan.get("SOC-003") == 1
    assert Alerte.query.filter_by(regle_id="SOC-003").first().gravite == "critique"
    assert not sum(detection.executer().values())                            # relancer ne duplique rien


def test_seuil_non_atteint_et_password_spraying(app):
    echecs("203.0.113.1", 4)
    echecs("203.0.113.2", 5, pas=900)                                        # 5 échecs, mais étalés sur une heure
    assert not sum(detection.executer().values())
    echecs("203.0.113.3", 4, comptes=("a", "b", "c", "d"))
    assert detection.executer() == {"SOC-002": 1}


def test_simulation_et_reglage(app, connecte):
    echecs("203.0.113.9", 8)
    c, r = connecte("l2"), RegleDetection.query.filter_by(code="SOC-001").first()
    c.post("/regles/executer", data={"simulation": "1"})
    assert Alerte.query.count() == 0
    c.post(f"/regles/{r.id}", data={"seuil": "abc", "fenetre_min": "10", "gravite": "elevee", "actif": "1"})
    assert db.session.get(RegleDetection, r.id).seuil == 5
    c.post(f"/regles/{r.id}", data={"seuil": "20", "fenetre_min": "10", "gravite": "elevee", "actif": "1"})
    c.post("/regles/executer")
    assert Alerte.query.count() == 0
    assert connecte("l1").post("/regles/executer").status_code == 403


def test_ioc_correspondance_exacte(app):
    db.session.add(IOC(type="ip", valeur="10.0.0.1", confiance=90))
    db.session.add(Evenement(source="fw", type_evenement="connexion_sortante", ip_source="10.0.0.12"))
    db.session.commit()
    assert not sum(detection.executer().values())
    db.session.add(Evenement(source="fw", type_evenement="connexion_sortante", ip_source="10.0.0.1"))
    db.session.commit()
    assert detection.executer() == {"SOC-008": 1}


# ------------------------------------------------------------------ alertes et triage
def test_actions_groupees(connecte):
    ids = [alerte().id for _ in range(3)]
    c = connecte("l1")
    c.post("/alertes/action-groupee", data={"action": "faux_positif", "alerte_ids": ids})       # sans justification
    assert Alerte.query.filter_by(statut="faux_positif").count() == 0
    c.post("/alertes/action-groupee", data={"action": "faux_positif", "alerte_ids": ids, "note": "Scanner interne"})
    db.session.expire_all()
    assert Alerte.query.filter_by(statut="faux_positif").count() == 3
    assert Historique.query.count() >= 1


def test_export_csv_sans_formule(connecte):
    alerte(description="=cmd|' /C calc'!A0")
    lignes = list(csv.reader(io.StringIO(connecte("l1").get("/alertes/export.csv").get_data(as_text=True).lstrip("\ufeff")), delimiter=";"))
    assert len(lignes) == 2 and not any(x.startswith("=") for x in lignes[1])


def test_valeurs_invalides_ne_font_pas_planter(connecte):
    a, c = alerte(), connecte("l2")
    for url, data in [(f"/alertes/{a.id}/qualifier", {"statut": "xx", "gravite": "xx", "assignee_id": "abc", "technique_mitre": "'; --"}),
                      ("/alertes/associer", {"incident_id": "abc", "alerte_ids": ["x", "1"]}),
                      ("/tickets/creer", {"titre": "y", "assignee_id": "zz", "incident_id": "99999999999999999999"}),
                      ("/tickets/creer", {"titre": "x" * 5000}),
                      ("/incidents/creer", {"titre": "", "priorite": "??"}),
                      ("/iocs/", {"type": "ip", "valeur": "pas une ip", "confiance": "beaucoup"})]:
        assert c.post(url, data=data).status_code in (302, 400), url
    for url in ("/alertes/?page=abc&tri=drop&sens=x&date=hier", "/logs/?debut=2026-99-99&equipement=x", "/incidents/?page=-4", "/enquete?ip=%00"):
        assert c.get(url).status_code in (200, 302, 400), url
    assert db.session.get(Alerte, a.id).gravite == "elevee" and len(Ticket.query.first().titre) <= 200


# ------------------------------------------------------------------ incidents
def test_incident_cloture_en_lecture_seule_puis_rouvert(connecte):
    inc = Incident.query.first()
    inc.statut, inc.cloture_le = "cloture", maintenant()
    db.session.commit()
    l1, mgr = connecte("l1"), connecte("mgr")
    l1.post(f"/incidents/{inc.id}/mettre-a-jour", data={"statut": "nouveau", "priorite": "faible"})
    l1.post(f"/incidents/{inc.id}/commenter", data={"texte": "après coup"})
    assert l1.post(f"/incidents/{inc.id}/rouvrir", data={"motif": "x"}).status_code == 403
    db.session.expire_all()
    assert inc.statut == "cloture" and inc.priorite == "elevee" and not inc.commentaires
    mgr.post(f"/incidents/{inc.id}/rouvrir", data={"motif": "Nouvelle connexion suspecte"})
    db.session.expire_all()
    assert inc.statut == "en_investigation" and inc.cloture_le is None


def test_playbook_escalade_et_notification(connecte):
    inc, c = Incident.query.first(), connecte("l1")
    c.post(f"/incidents/{inc.id}/playbook", data={"playbook": "force_brute"})
    n = len(inc.actions_nist)
    assert n >= 5
    c.post(f"/incidents/{inc.id}/playbook", data={"playbook": "force_brute"})
    db.session.expire_all()
    assert len(inc.actions_nist) == n                                        # pas de doublon
    c.post(f"/incidents/{inc.id}/escalader", data={"assignee_id": uid("l2"), "motif": "Compte root"})
    db.session.expire_all()
    assert inc.statut == "escalade" and Notification.query.filter_by(user_id=uid("l2")).count() == 1
    assert connecte("l2").get("/api/direct").get_json()["non_lues"] == 1


def test_preuve_alteree_detectee(app, connecte, tmp_path):
    app.instance_path, app.config["ALLOWED_EXTENSIONS"] = str(tmp_path), {"log"}     # jamais dans le vrai dossier de preuves
    c = connecte("l1")
    c.post("/incidents/1/piece", data={"fichier": (io.BytesIO(b"journal original"), "preuve.log")}, content_type="multipart/form-data")
    piece = Incident.query.first().pieces[0]
    ok = c.post(f"/incidents/piece/{piece.id}/verifier", follow_redirects=True).get_data(as_text=True)
    fichier = next(tmp_path.rglob("*preuve.log"))
    fichier.write_bytes(fichier.read_bytes() + b" modifie")
    ko = c.post(f"/incidents/piece/{piece.id}/verifier", follow_redirects=True).get_data(as_text=True)
    assert 'class="bulle success"' in ok and 'class="bulle danger"' in ko


def test_graphe_investigation(connecte):
    inc = Incident.query.first()
    a = alerte(technique_mitre="T1110")
    inc.alertes.append(a)
    db.session.commit()
    g = connecte("l1").get(f"/incidents/{inc.id}/graphe.json").get_json()
    noms = {n["id"] for n in g["noeuds"]}
    assert len(noms) >= 3 and all(x["de"] in noms and x["vers"] in noms for x in g["liens"])


# ------------------------------------------------------------------ équipe
def test_passation(connecte):
    l1, l2 = connecte("l1"), connecte("l2")
    l1.post("/passation/", data={"quart": "matin", "destinataire_id": uid("l1"), "resume": "à moi-même"})
    assert Passation.query.count() == 0
    l1.post("/passation/", data={"quart": "matin", "destinataire_id": uid("l2"), "resume": "RAS", "vigilance": "203.0.113.9"})
    p = Passation.query.one()
    l1.post(f"/passation/{p.id}/accepter")
    assert Passation.query.one().accusee_le is None
    l2.post(f"/passation/{p.id}/accepter")
    db.session.expire_all()
    assert Passation.query.one().accusee_le


def test_notification_privee(connecte):
    n = Notification(user_id=uid("l2"), titre="Secret", lien="/", niveau="info")
    db.session.add(n)
    db.session.commit()
    assert connecte("l1").get(f"/notifications/{n.id}").status_code == 404


# ------------------------------------------------------------------ API
def test_jeton_api(app, connecte):
    page = connecte("l2").post("/profil/jetons", data={"nom": "script"}, follow_redirects=True).get_data(as_text=True)
    cle = re.search(r"soc_[\w-]{20,}", page).group(0)
    h, c = {"Authorization": f"Bearer {cle}"}, app.test_client()
    lot = [{"type": "echec_authentification", "utilisateur": "root", "ip": "203.0.113.9"} for _ in range(6)]
    r = c.post("/api/evenements", json=lot, headers=h)
    assert r.status_code == 201 and r.get_json()["alertes_creees"] == {"SOC-001": 1}
    assert c.post("/api/evenements", json=[{"ip": "x"}], headers=h).status_code == 400
    assert c.post("/api/alertes", json={"description": "EDR", "gravite": "critique", "mitre": "T1486"}, headers=h).status_code == 201
    assert c.get("/api/alertes", headers={"Authorization": "Bearer soc_faux"}).status_code == 401
    u = db.session.get(User, uid("l2"))
    u.actif = False
    db.session.commit()
    assert app.test_client().get("/api/me", headers=h).status_code == 401      # compte désactivé : jeton mort


def test_api_interdite_a_l1(connecte):
    assert connecte("l1").post("/api/evenements", json=[{"type": "x"}]).status_code == 403


# ------------------------------------------------------------------ recherche, enquête, réseau
def test_recherche_et_enquete(connecte):
    alerte(description="Connexion étrange")
    c = connecte("l1")
    assert "203.0.113.9" in c.get("/enquete?ip=203.0.113.9").get_data(as_text=True)
    assert c.get("/api/recherche?q=étrange").get_json()["groupes"]
    assert "&lt;script&gt;" in c.get("/recherche?q=<script>alert(1)</script>").get_data(as_text=True)


def test_balayage_regroupe_en_un_incident(connecte):
    c = connecte("l1")
    with open(os.path.join(SAMPLES, "lab.pcap"), "rb") as f:
        c.post("/pcap/", data={"pcap_file": (f, "lab.pcap")}, content_type="multipart/form-data")
    cap = Capture.query.one()
    scan = FluxReseau.query.filter(FluxReseau.motif.like("Balayage%")).all()
    page = c.get(f"/pcap/captures/{cap.id}").get_data(as_text=True)
    assert len(scan) > 10 and page.count("Ouvrir un incident") < 8
    c.post(f"/pcap/flux/{scan[0].id}/creer-incident")
    db.session.expire_all()
    assert {f.incident_id for f in scan} == {scan[0].incident_id} and scan[0].incident_id


def test_demo_utilisable_une_seule_fois(app):
    from app.demo import charger_demo
    charger_demo()
    n = Alerte.query.count()
    assert n > 60 and Alerte.query.filter(Alerte.regle_id.like("SOC-%")).count() >= 6
    charger_demo()
    assert Alerte.query.count() == n


def test_statiques_versionnes_et_gardes(app):
    import re
    client = app.test_client()
    page = client.get("/login").get_data(as_text=True)
    adresse = re.search(r'/static/css/app\.css\?v=\d+', page).group(0)
    assert "max-age=31536000" in client.get(adresse).headers["Cache-Control"]
    assert "max-age" not in client.get("/static/css/app.css").headers.get("Cache-Control", "")
