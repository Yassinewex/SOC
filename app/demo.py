"""Jeu de démonstration : 14 jours d'activité d'un petit SOC (page Scénarios et seed_demo.py).

Données fictives et reproductibles : réseau de laboratoire 192.168.56.0/24 et plages réservées à la documentation
(RFC 5737). Les alertes SOC-xxx ne sont pas écrites ici : elles sont produites par le moteur de corrélation.
"""
import json
import os
import random
from datetime import timedelta
from . import db, detection, playbooks
from .models import (ActionNIST, Alerte, Capture, Commentaire, Equipement, Evenement, FluxReseau, Historique, Incident,
                     IOC, Notification, Passation, Ticket, User)
from .temps import maintenant

ATTAQUANT, C2, WEB, SCAN = "192.168.56.20", "203.0.113.45", "198.51.100.77", "198.51.100.23"
EQUIPEMENTS = [  # nom, ip, système, état, agent, criticité, propriétaire
    ("srv-linux-01", "192.168.56.10", "Ubuntu 22.04", "actif", "001", "elevee", "Équipe systèmes"),
    ("srv-web-02", "192.168.56.11", "Debian 12", "actif", "002", "critique", "Équipe web"),
    ("pc-compta-03", "192.168.56.30", "Windows 10", "actif", "003", "elevee", "Service comptabilité"),
    ("pc-rh-04", "192.168.56.31", "Windows 11", "inactif", "004", "moyenne", "Ressources humaines"),
    ("srv-ad-05", "192.168.56.12", "Windows Server 2022", "actif", "005", "critique", "Équipe systèmes"),
    ("srv-bdd-06", "192.168.56.15", "Rocky Linux 9", "actif", "006", "critique", "Équipe données"),
    ("fw-perimetre", "192.168.56.1", "pfSense 2.7", "actif", None, "critique", "Équipe réseau"),
    ("imprimante-07", "192.168.56.60", "Firmware embarqué", "non_supervise", None, "faible", "Services généraux")]
COMPTES = ["deploy", "a.benali", "s.idrissi", "compta01", "rh.user", "svc-backup", "m.tazi"]
BRUIT = [  # alertes courantes : source, règle, description, gravité, technique, machine, ip
    ("wazuh", "5710", "sshd: tentative de connexion avec un utilisateur inexistant", "moyenne", "T1110.001", 0, SCAN),
    ("wazuh", "5503", "PAM: échec d'ouverture de session", "faible", None, 1, "192.168.56.5"),
    ("wazuh", "18152", "Windows: plusieurs échecs d'ouverture de session", "moyenne", "T1110", 3, "192.168.56.31"),
    ("wazuh", "502", "Redémarrage de l'agent Wazuh", "faible", None, 2, None),
    ("wazuh", "31101", "Serveur web : erreurs 404 répétées", "faible", None, 1, SCAN),
    ("suricata", "2010935", "ET SCAN Suspicious inbound to MSSQL port 1433", "moyenne", "T1046", 5, SCAN),
    ("suricata", "2001219", "ET SCAN Potential SSH Scan", "moyenne", "T1046", 0, SCAN),
    ("suricata", "2013028", "ET POLICY curl User-Agent Outbound", "faible", None, 1, "192.168.56.11"),
    ("wazuh", "31103", "Attaque web : tentative d'injection SQL", "elevee", "T1190", 1, WEB),
    ("wazuh", "60122", "Windows: échec d'ouverture de session d'un compte de service", "moyenne", "T1110", 4, "192.168.56.12"),
    ("suricata", "2027865", "ET INFO Observed DNS Query to .top TLD", "moyenne", "T1071.004", 2, "192.168.56.30"),
    ("wazuh", "550", "Modification d'un fichier sensible (/etc/passwd)", "elevee", "T1098", 0, None)]


def _equipements(now):
    eq = []
    for nom, ip, systeme, etat, agent, criticite, proprietaire in EQUIPEMENTS:
        e = Equipement.query.filter_by(nom=nom).first()
        if not e:
            e = Equipement(nom=nom, adresse_ip=ip, systeme=systeme, etat=etat, agent_wazuh_id=agent, criticite=criticite,
                           proprietaire=proprietaire,
                           derniere_communication=None if etat == "non_supervise" else
                           now - timedelta(minutes=2 if etat == "actif" else 1500))
            db.session.add(e)
        eq.append(e)
    db.session.flush()
    return eq


def _evenements(now, eq, rng):
    """Activité normale (heures ouvrées surtout) + les attaques que le moteur de corrélation doit retrouver."""
    lot = []

    def ev(dt, source, typ, user, ip, machine, message):
        lot.append(Evenement(horodatage=dt, source=source, type_evenement=typ, utilisateur=user, ip_source=ip,
                             equipement_id=eq[machine].id, message=message))
    for j in range(14):
        jour = (now - timedelta(days=j)).replace(hour=0, minute=0, second=0, microsecond=0)
        ouvre = jour.weekday() < 5
        for _ in range(rng.randint(55, 80) if ouvre else rng.randint(12, 20)):
            dt = jour + timedelta(hours=min(23, max(6, rng.gauss(13, 3.2))), minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))
            if dt > now:
                continue
            u, m = rng.choice(COMPTES), rng.randint(0, 5)
            poste = f"192.168.56.{100 + COMPTES.index(u)}"
            typ = rng.choices(["connexion_reussie", "deconnexion", "elevation_privileges", "echec_authentification", "processus_cree"],
                              [42, 24, 12, 9, 13])[0]
            windows = m in (2, 3, 4)
            ev(dt, "windows" if windows else "ssh", typ, u, None if typ == "processus_cree" else poste, m,
               f"Windows Security : {typ.replace('_', ' ')} ({u})" if windows else f"sshd: {typ.replace('_', ' ')} pour {u} depuis {poste}")
    # Force brute SSH d'aujourd'hui, suivie d'une connexion réussie (SOC-001 puis SOC-003)
    t0 = now - timedelta(minutes=38)
    for i in range(16):
        ev(t0 + timedelta(seconds=25 * i), "ssh", "echec_authentification", "root", ATTAQUANT, 0,
           f"sshd: Failed password for root from {ATTAQUANT} port {40000 + i} ssh2")
    ev(t0 + timedelta(minutes=9), "ssh", "connexion_reussie", "root", ATTAQUANT, 0,
       f"sshd: Accepted password for root from {ATTAQUANT} port 40100 ssh2")
    # Password spraying sur l'Active Directory il y a 3 jours (SOC-002)
    t0 = now - timedelta(days=3, hours=2)
    for i, u in enumerate(COMPTES * 2):
        ev(t0 + timedelta(seconds=40 * i), "windows", "echec_authentification", u, SCAN, 4,
           f"Windows Security 4625 : échec d'ouverture de session pour {u} depuis {SCAN}")
    # Actions suspectes d'administration il y a 1 jour (SOC-005, 006, 004)
    t0 = now - timedelta(days=1, hours=4)
    for k, (typ, eid) in enumerate((("compte_cree", 4720), ("ajout_groupe_privilegie", 4732), ("journal_efface", 1102))):
        ev(t0 + timedelta(minutes=6 * k), "windows", typ, "support_tmp", None, 4, f"Windows Security {eid} : support_tmp")
    # Contact avec une adresse connue de la Threat Intelligence il y a 5 h (SOC-008)
    for i in range(6):
        ev(now - timedelta(hours=5, minutes=-10 * i), "syslog", "connexion_sortante", None, C2, 2,
           f"filterlog: pass out tcp 192.168.56.30 → {C2}:443")
    db.session.add_all(lot)
    return len(lot)


def _iocs(now):
    lignes = [("ip", C2, "Serveur C2 — campagne fictive de laboratoire", "misp", 90, "T1071", "Command and Control"),
              ("domain", "malicious.example.test", "Domaine de distribution", "misp", 90, "T1566", "Initial Access"),
              ("ip", WEB, "Source d'injections SQL", "wazuh", 80, "T1190", "Initial Access"),
              ("ip", SCAN, "Scanner de ports et password spraying", "suricata", 65, "T1046", "Discovery"),
              ("hash", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "Fichier de test EICAR", "manuel", 100, "T1204", "Execution")]
    res = {}
    for i, (typ, val, menace, source, conf, tech, tact) in enumerate(lignes):
        res[val] = IOC.query.filter_by(valeur=val).first() or IOC(
            type=typ, valeur=val, menace=menace, source=source, confiance=conf, technique_mitre=tech, tactique_mitre=tact,
            cree_le=now - timedelta(days=9 - i))
        db.session.add(res[val])
    db.session.flush()
    return res


def _tracer(user, action, objet, objet_id, quand, details=None):
    db.session.add(Historique(utilisateur_id=user.id if user else None, action=action, objet=objet, objet_id=objet_id,
                              horodatage=quand, details=details, ip="192.168.56.5"))


def _alertes_passees(now, eq, l1, l2, rng):
    """Alertes de fond : anciennes déjà qualifiées, récentes partiellement traitées."""
    delais = {"critique": 9, "elevee": 35, "moyenne": 120, "faible": 420}
    creees = []
    for j in range(14):
        for _ in range(rng.randint(3, 8)):
            source, regle, desc, grav, tech, m, ip = rng.choices(BRUIT, [9, 7, 6, 4, 6, 6, 6, 4, 4, 5, 5, 2])[0]
            dt = now - timedelta(days=j, minutes=rng.randint(20, 1400))
            a = Alerte(horodatage=dt, recue_le=dt + timedelta(minutes=1), source_detection=source, regle_id=regle,
                       description=desc, gravite=grav, technique_mitre=tech, equipement_id=eq[m].id, ip_concernee=ip)
            age_h = (now - dt).total_seconds() / 3600
            if age_h > 30 or rng.random() < 0.45:
                qui = l1 if rng.random() < 0.7 else l2
                prise = a.recue_le + timedelta(minutes=max(2, rng.gauss(delais[grav], delais[grav] * 0.6)))
                fin = prise + timedelta(minutes=rng.randint(6, 75))
                if fin < now:
                    a.assignee, a.prise_en_charge_le = qui, prise
                    a.statut = "faux_positif" if rng.random() < (0.55 if grav == "faible" else 0.24) else "traitee"
                    a.qualifiee_le, a.qualifiee_par = fin, qui
                    a.analyse = "Comportement comparé à l'historique de la machine."
                    a.decision = ("Activité légitime confirmée avec l'équipe concernée." if a.statut == "faux_positif"
                                  else "Source bloquée, aucune compromission constatée.")
            db.session.add(a)
            creees.append(a)
    return creees


def _incident(now, titre, categorie, priorite, statut, jours, l1, l2, resp, alertes, playbook, phase, duree_h=None, description=""):
    cree = now - timedelta(days=jours)
    inc = Incident(titre=titre, categorie=categorie, priorite=priorite, statut=statut, phase_nist=phase, playbook=playbook,
                   cree_le=cree, createur=l1, assignee=l2 if statut == "escalade" else l1, responsable=resp, description=description)
    if statut in ("resolu", "cloture"):
        inc.resolu_le = cree + timedelta(hours=duree_h)
    if statut == "cloture":
        inc.cloture_le = inc.resolu_le + timedelta(hours=2)
    inc.alertes = alertes
    db.session.add(inc)
    db.session.flush()
    for a in alertes:
        if a.statut == "nouvelle":
            a.statut, a.assignee = "traitee" if inc.resolu_le else "en_analyse", inc.assignee
            a.prise_en_charge_le = max(a.recue_le, min(now, cree))
            if inc.resolu_le:
                a.qualifiee_le, a.qualifiee_par = max(a.recue_le, inc.resolu_le), inc.assignee
    _tracer(l1, "creation_incident", "incident", inc.id, cree, f"{len(alertes)} alerte(s)")
    phases = ["preparation", "detection_analyse", "confinement", "eradication_recuperation", "retour_experience"]
    rang, pas = phases.index(phase), 0
    fin_travail = (inc.cloture_le or inc.resolu_le or now) - timedelta(minutes=10)
    for ph, desc in playbooks.PLAYBOOKS[playbook]["actions"]:
        pas += 1
        etat = "validee" if phases.index(ph) < rang or statut == "cloture" else "en_cours" if ph == phase else "a_faire"
        act = ActionNIST(incident_id=inc.id, phase=ph, description=desc, responsable=inc.assignee, statut=etat,
                         preuve="Réalisé et vérifié : référence dans le journal de l'équipe." if etat == "validee" else None)
        db.session.add(act)
        db.session.flush()
        if etat == "validee":
            quand = min(fin_travail, cree + (fin_travail - cree) * pas / 10)
            _tracer(resp, "validation_action_nist", "incident", inc.id, quand, f"action #{act.id}: Réalisée → Validée")
    if inc.resolu_le:
        _tracer(l1, "changement_statut", "incident", inc.id, inc.resolu_le, "En investigation → Résolu")
    if inc.cloture_le:
        _tracer(resp, "changement_statut", "incident", inc.id, inc.cloture_le, "Résolu → Clôturé")
    return inc


def _capture(auteur):
    """Analyse réelle du PCAP d'exemple s'il est présent."""
    chemin = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "lab.pcap")
    if Capture.query.first() or not os.path.isfile(chemin):
        return
    import hashlib
    from .pcap_analyzer import analyser
    with open(chemin, "rb") as f:
        brut = f.read()
    r = analyser(brut)
    c = Capture(nom="lab.pcap", type="pcap", sha256=hashlib.sha256(brut).hexdigest(), nb_paquets=r["resume"]["nb_paquets"],
                nb_flux=r["resume"]["nb_flux"], nb_suspects=r["resume"]["nb_flux_suspects"], auteur=auteur,
                resume=json.dumps(r["resume"], default=str))
    c.flux = [FluxReseau(fichier_source="lab.pcap", **{k: f[k] for k in (
        "protocole", "ip_src", "ip_dst", "port_src", "port_dst", "service", "nb_paquets", "nb_octets", "suspect", "motif")})
        for f in r["flux"]]
    db.session.add(c)


def charger_demo(force=False):
    """Crée les données de démo. Retourne (nb_equipements, nb_alertes, nb_evenements) ; (0,0,0) si des alertes existent déjà."""
    if not force and Alerte.query.first():
        return 0, 0, 0
    now, rng = maintenant().replace(microsecond=0), random.Random(2026)
    role = lambda r: User.query.filter_by(role=r, actif=True).order_by(User.id).first()
    l1, l2, resp = role("analyste_l1"), role("analyste_l2"), role("responsable_soc")
    eq = _equipements(now)
    ioc = _iocs(now)
    nb_ev = _evenements(now, eq, rng)
    if l1 and l2:
        _alertes_passees(now, eq, l1, l2, rng)

    def alerte(delta, source, regle, desc, grav, tech, m, ip, user=None):
        a = Alerte(horodatage=now - delta, recue_le=now - delta, source_detection=source, regle_id=regle, description=desc,
                   gravite=grav, technique_mitre=tech, equipement_id=eq[m].id, ip_concernee=ip, utilisateur_concerne=user)
        if ip in ioc:
            a.iocs.append(ioc[ip])
        db.session.add(a)
        return a
    H, D = (lambda h: timedelta(hours=h)), (lambda d: timedelta(days=d))
    c2 = [alerte(H(5), "suricata", "2024897", "ET MALWARE — communication vers un serveur C2 connu", "critique", "T1071", 2, C2),
          alerte(H(4.6), "suricata", "2027758", "ET DNS Query for suspicious domain malicious.example.test", "elevee", "T1071.004", 2, "192.168.56.30"),
          alerte(H(4.4), "wazuh", "92052", "Windows: PowerShell lancé avec une commande encodée", "elevee", "T1059.001", 2, "192.168.56.30", "compta01")]
    sql = [alerte(H(27), "wazuh", "31103", "Attaque web : injection SQL probable sur /recherche", "critique", "T1190", 1, WEB),
           alerte(H(26.8), "suricata", "2100498", "GPL ATTACK_RESPONSE — réponse « id » du serveur", "elevee", "T1190", 1, WEB)]
    phish = [alerte(D(6), "wazuh", "87105", "Pièce jointe malveillante détectée par l'antivirus", "elevee", "T1566", 3, "192.168.56.31", "rh.user")]
    ssh = [alerte(D(10), "wazuh", "5763", "sshd: brute force — multiples échecs d'authentification SSH", "elevee", "T1110", 5, SCAN, "root")]
    scan = [alerte(D(12), "suricata", "2010937", "ET SCAN Nmap — balayage de ports détecté", "moyenne", "T1046", 6, SCAN)]
    alerte(timedelta(minutes=11), "wazuh", "100210", "Fichiers renommés en masse : comportement de rançongiciel", "critique", "T1486", 5, None, "svc-backup")
    alerte(timedelta(minutes=48), "suricata", "2023476", "ET SCAN Nmap — balayage de ports détecté", "moyenne", "T1046", 1, ATTAQUANT)
    db.session.flush()

    if l1 and l2 and resp and not Incident.query.filter(Incident.titre.like("Poste comptabilité%")).first():
        P = dict(l1=l1, l2=l2, resp=resp)
        a = _incident(now, "Poste comptabilité : communication avec un serveur C2", "exfiltration", "critique", "escalade", 0.13,
                      alertes=c2, playbook="exfiltration", phase="confinement", **P,
                      description="Le poste pc-compta-03 contacte 203.0.113.45, adresse connue de MISP, après l'exécution d'un "
                                  "script PowerShell encodé. Risque d'exfiltration de données comptables.")
        a.iocs_associes = [ioc[C2], ioc["malicious.example.test"]]
        b = _incident(now, "Injection SQL sur le site institutionnel", "web", "elevee", "en_investigation", 1.1,
                      alertes=sql, playbook="web", phase="detection_analyse", **P,
                      description="Requêtes d'injection sur le formulaire de recherche. Le serveur a répondu : exploitation à confirmer.")
        c = _incident(now, "Hameçonnage ciblant le service RH", "phishing", "moyenne", "resolu", 6, alertes=phish,
                      playbook="phishing", phase="retour_experience", duree_h=20, **P,
                      description="Faux CV contenant une macro, reçu par deux personnes, bloqué avant exécution.")
        _incident(now, "Force brute SSH sur le serveur de base de données", "acces", "elevee", "cloture", 10, alertes=ssh,
                  playbook="force_brute", phase="retour_experience", duree_h=7, **P,
                  description="Tentatives depuis Internet sur le compte root. Aucune connexion réussie.")
        _incident(now, "Balayage de ports sur le pare-feu", "reseau", "faible", "cloture", 12, alertes=scan,
                  playbook="reseau", phase="retour_experience", duree_h=3, **P, description="Reconnaissance automatisée depuis Internet.")
        _tracer(l1, "escalade", "incident", a.id, now - H(2.7), f"vers {l2.username}")
        for inc, qui, h, txt in (
                (a, l1, 2.9, "Trafic HTTPS régulier toutes les 10 minutes vers 203.0.113.45 : rythme typique d'une balise C2."),
                (a, l1, 2.7, f"Escalade vers {l2.nom_complet} (L2). Motif : poste sensible, processus à analyser en mémoire."),
                (a, l2, 2.1, "Poste isolé du réseau. Image mémoire en cours, ne pas redémarrer la machine."),
                (b, l1, 22, "Les paramètres « UNION SELECT » apparaissent dans 14 requêtes. Journaux applicatifs demandés à l'équipe web.")):
            db.session.add(Commentaire(incident_id=inc.id, auteur=qui, texte=txt, cree_le=now - H(h)))
        for titre, prio, statut, inc, qui, j in (
                ("Bloquer 203.0.113.45 sur le pare-feu", "critique", "en_cours", a, l2, 0.08),
                ("Obtenir les journaux applicatifs du site", "elevee", "ouvert", b, l1, 0.9),
                ("Session de sensibilisation au hameçonnage (RH)", "moyenne", "ouvert", c, resp, 4),
                ("Remplacer l'agent Wazuh de pc-rh-04 (inactif)", "moyenne", "ouvert", None, l1, 1),
                ("Désactiver l'authentification SSH par mot de passe", "elevee", "termine", None, l2, 9)):
            db.session.add(Ticket(titre=titre, priorite=prio, statut=statut, incident_id=inc.id if inc else None,
                                  assignee=qui, cree_le=now - D(j)))
        db.session.add(Notification(user_id=l2.id, titre=f"Incident {a.reference} escaladé par {l1.nom_complet} : {a.titre}",
                                    lien=f"/incidents/{a.id}", niveau="critique", cree_le=now - H(2.7)))
        if not Passation.query.first():
            photo = dict(nouvelles=6, critiques=1, en_analyse=3, hors_delai=1, nb_incidents=1, incidents=[
                dict(id=b.id, reference=b.reference, titre=b.titre, priorite=b.priorite, statut=b.statut, assignee=l1.nom_complet, depasse=False)])
            db.session.add(Passation(quart="nuit", auteur=l2, destinataire=l1, cree_le=now - H(9), accusee_le=now - H(8.8), instantane=json.dumps(photo),
                                     resume="Nuit calme. Injection SQL toujours en investigation, l'équipe web répond ce matin.",
                                     vigilance="Surveiller 198.51.100.77 : retours toutes les 2 heures environ."))
    db.session.commit()
    detection.executer(jours=15)
    _capture(l2)
    db.session.commit()
    return len(eq), Alerte.query.count(), nb_ev
