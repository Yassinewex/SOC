"""Playbooks de réponse : actions types par phase NIST, appliquées en un clic à un incident puis adaptées."""
from collections import Counter

PLAYBOOKS = {
    "force_brute": dict(nom="Force brute / compte compromis", categorie="acces", techniques=("T1110", "T1078", "T1021"),
        resume="Échecs d'authentification massifs, avec ou sans connexion réussie.", actions=[
        ("preparation", "Vérifier que la journalisation SSH / Windows est active et que les contacts d'astreinte sont à jour"),
        ("detection_analyse", "Lister les comptes visés et rechercher une connexion réussie après les échecs"),
        ("detection_analyse", "Vérifier la réputation de l'adresse IP source (Threat Intelligence, MISP)"),
        ("confinement", "Bloquer l'adresse IP source sur le pare-feu"),
        ("confinement", "Désactiver ou verrouiller les comptes compromis et fermer leurs sessions"),
        ("eradication_recuperation", "Réinitialiser les mots de passe concernés et contrôler les clés SSH autorisées"),
        ("eradication_recuperation", "Activer l'authentification multifacteur et limiter les tentatives (fail2ban, GPO)"),
        ("retour_experience", "Mettre à jour les seuils de détection et documenter les leçons retenues")]),
    "malware": dict(nom="Code malveillant / rançongiciel", categorie="malware", techniques=("T1486", "T1204", "T1059", "T1105"),
        resume="Exécution d'un programme malveillant ou chiffrement de fichiers.", actions=[
        ("preparation", "Vérifier la disponibilité et l'intégrité des sauvegardes hors ligne"),
        ("detection_analyse", "Identifier le patient zéro, le vecteur d'entrée et l'empreinte du fichier"),
        ("detection_analyse", "Rechercher l'empreinte et les domaines contactés sur tout le parc"),
        ("confinement", "Isoler les machines infectées du réseau sans les éteindre (préserver la mémoire)"),
        ("confinement", "Bloquer les domaines et adresses IP de commande et contrôle"),
        ("eradication_recuperation", "Réinstaller les machines touchées à partir d'une image saine"),
        ("eradication_recuperation", "Restaurer les données depuis une sauvegarde vérifiée"),
        ("retour_experience", "Rédiger la chronologie complète et les mesures de prévention")]),
    "phishing": dict(nom="Hameçonnage", categorie="phishing", techniques=("T1566",),
        resume="Courriel frauduleux signalé ou identifiants saisis sur un faux site.", actions=[
        ("preparation", "Rappeler le canal de signalement des courriels suspects"),
        ("detection_analyse", "Analyser l'en-tête, l'expéditeur, les liens et les pièces jointes du message"),
        ("detection_analyse", "Identifier tous les destinataires et ceux qui ont cliqué"),
        ("confinement", "Supprimer le message des boîtes et bloquer l'expéditeur et l'URL"),
        ("confinement", "Réinitialiser les mots de passe des personnes ayant saisi leurs identifiants"),
        ("eradication_recuperation", "Vérifier les règles de transfert et les connexions récentes des boîtes touchées"),
        ("retour_experience", "Organiser une sensibilisation ciblée à partir de cet exemple")]),
    "reseau": dict(nom="Reconnaissance / scan réseau", categorie="reseau", techniques=("T1046", "T1595", "T1018"),
        resume="Balayage de ports ou de machines, trafic réseau anormal.", actions=[
        ("preparation", "Confirmer la liste des scanners autorisés (audit interne, supervision)"),
        ("detection_analyse", "Déterminer les ports et machines visés à partir du PCAP et des alertes IDS"),
        ("confinement", "Bloquer la source sur le pare-feu périmétrique"),
        ("eradication_recuperation", "Fermer les services exposés inutilement et corriger les versions vulnérables"),
        ("retour_experience", "Ajuster les signatures Suricata et la segmentation réseau")]),
    "web": dict(nom="Attaque d'application web", categorie="web", techniques=("T1190",),
        resume="Injection, exploitation d'une vulnérabilité applicative.", actions=[
        ("preparation", "Vérifier l'accès aux journaux applicatifs et au contact de l'équipe de développement"),
        ("detection_analyse", "Extraire les requêtes malveillantes et déterminer si l'exploitation a réussi"),
        ("confinement", "Activer une règle WAF ou retirer temporairement la page vulnérable"),
        ("eradication_recuperation", "Corriger la vulnérabilité, rechercher des webshells et changer les secrets exposés"),
        ("eradication_recuperation", "Vérifier l'intégrité de la base de données"),
        ("retour_experience", "Ajouter un test de sécurité couvrant cette vulnérabilité")]),
    "exfiltration": dict(nom="Exfiltration / commande et contrôle", categorie="exfiltration",
        techniques=("T1071", "T1041", "T1048", "T1571", "T1572"),
        resume="Communication vers une infrastructure adverse, sortie de données.", actions=[
        ("preparation", "Identifier le responsable des données et le référent juridique (CNDP / RGPD)"),
        ("detection_analyse", "Mesurer le volume, la durée et la destination des échanges"),
        ("detection_analyse", "Identifier le processus à l'origine des connexions"),
        ("confinement", "Couper la communication (pare-feu, DNS) et isoler la machine"),
        ("eradication_recuperation", "Supprimer la porte dérobée et renouveler les secrets accessibles depuis la machine"),
        ("retour_experience", "Évaluer l'obligation de notification et renforcer le filtrage sortant")]),
}


def categorie_probable(alertes):
    """Catégorie d'incident la plus cohérente avec les techniques ATT&CK des alertes."""
    votes = Counter(p["categorie"] for a in alertes for p in PLAYBOOKS.values()
                    if (a.technique_mitre or "").split(".")[0] in p["techniques"])
    return votes.most_common(1)[0][0] if votes else "autre"


def suggere(inc):
    """Clé du playbook adapté à la catégorie de l'incident, ou None."""
    return next((k for k, p in PLAYBOOKS.items() if p["categorie"] == inc.categorie), None)
