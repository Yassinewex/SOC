# SOC — Cyber Security Operations Center

Plateforme web pour une équipe SOC : collecte des journaux, détection, triage, investigation, réponse NIST et rapports.
Elle relie Wazuh, Suricata, MISP et MITRE ATT&CK, et fonctionne aussi sans eux (import de fichiers, réseau isolé).

![Tableau de bord](../captures/02-tableau-de-bord.png)

## Lancer
**Windows** : installer Python 3.10 ou plus, puis double-cliquer sur `lancer.bat`. La première installation demande Internet.

**Autre système**

    pip install -r requirements.txt
    python seed.py          # comptes de démonstration
    python seed_demo.py     # 14 jours de données fictives (facultatif)
    python run.py           # http://localhost:5000

| Compte | Rôle | Peut |
|---|---|---|
| `l1` | Analyste L1 | trier, qualifier, ouvrir et escalader un incident |
| `l2` | Analyste L2 | + importer, régler les règles, investiguer |
| `manager` | Responsable SOC | + valider, clôturer, rouvrir, rapports, audit |
| `admin` | Administrateur | comptes, équipements ; lecture seule sur les incidents |

Mot de passe de démonstration : `Soc@2026`.

## Modules
| Module | Contenu |
|---|---|
| Tableau de bord | alertes à trier, hors délai, MTTA, charge de l'équipe, activité par heure |
| Triage | file par gravité, délai restant, clavier (J, K, P, Entrée), transfert L2 |
| Alertes | filtres, tri, actions groupées, export CSV, fiche d'analyse |
| Incidents | liste ou tableau, fil, graphe d'investigation, preuves avec empreinte SHA-256, playbooks, plan NIST, rapport PDF |
| Tickets, passation de quart | tâches ; transmission avec photo de la situation et accusé de réception |
| Recherche et enquête | Ctrl+K partout ; fiche complète d'une adresse IP |
| Journaux | auth.log, Windows Security, Wazuh ; connexions inhabituelles |
| Analyse réseau | PCAP sans Wireshark, alertes Suricata |
| Threat Intelligence | IOC, recherche MISP, corrélation |
| Règles, matrice ATT&CK | 8 règles réglables avec simulation ; couverture par technique |
| Équipements, connecteurs | parc, criticité, état des outils reliés |
| Rapports, audit, utilisateurs | indicateurs par analyste, PDF, qui a fait quoi, rôles |

## API
Créer un jeton dans Mon profil, puis `Authorization: Bearer soc_…`.
Lecture : `/api/stats`, `/api/alertes`, `/api/incidents`, `/api/iocs`, `/api/equipements`, `/api/evenements`.
Envoi : `POST /api/evenements` (la corrélation s'exécute), `POST /api/alertes`, `POST /api/alertes/<id>/statut`.

## Mise en service réelle
1. `cp .env.example .env`, définir `POSTGRES_PASSWORD`, puis `docker compose up -d --build`.
2. `docker compose exec soc python seed.py --production` : crée un seul administrateur, mot de passe provisoire affiché une fois.
   Ne lancez pas `seed.py` seul : ses comptes de démonstration ont un mot de passe public.
3. Placer un reverse proxy HTTPS devant, avec `SESSION_COOKIE_SECURE=1` et `TRUST_PROXY=1`.
4. Relier Wazuh et MISP (`docs/LABO.md`), avec `WAZUH_VERIFY_TLS=1` et `MISP_VERIFY_TLS=1` si les certificats sont valides.
   Synchronisation régulière : `*/5 * * * * python sync_wazuh.py 1`.
5. Sauvegarder les volumes `pgdata` (base) et `instance` (preuves et clé secrète).

Mise à jour depuis SOCManager : copier l'ancien dossier `instance/`. Avec Docker, garder aussi `POSTGRES_DB=socmanager` et l'ancien mot de passe.

## Sécurité
Double authentification, jetons d'API hachés, blocage après 5 échecs, sessions fermées au changement de mot de passe, CSRF,
CSP stricte, rôles vérifiés côté serveur, exports CSV protégés contre les formules, journal d'audit.

## Tests
    pip install -r requirements-dev.txt
    python -m pytest -n auto

Sur PostgreSQL : `TEST_DATABASE_URL=postgresql+psycopg2://…/soc_{worker}` (une base vide par processus : `soc_gw0`, `soc_gw1`…).

Voir aussi [ARCHITECTURE](ARCHITECTURE.md), [SCENARIOS](SCENARIOS.md), [LABO](LABO.md) et [NOUVEAUTES](NOUVEAUTES.md).
