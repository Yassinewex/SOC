# Architecture

```
Navigateur ── Interface Web (HTML/JS/SVG) ──┐
Scripts / outils ── API REST JSON (/api) ──┤
                                           ▼
                     Backend Flask (blueprints) + authentification, rôles, CSRF, audit
        ┌───────────────┬───────────────┬────────────────┬──────────────┐
   collecte.py      pcap_analyzer     misp_client     nist.py / rapports.py
   winlogs.py        ids.py (Suricata   mitre.py        pdf_report.py
   wazuh_client.py   + TShark option)
        │               │                │
   Wazuh (API 55000 +   Suricata (eve.json  MISP (API REST)
   indexeur 9200)       ou rejeu d'un PCAP) ou mode démo hors-ligne
                                           ▼
                           PostgreSQL (SQLite en développement)
```
Principe : Wazuh, Suricata et MISP restent les outils spécialisés ; cette application est la couche qui les connecte
(aucun SIEM n'est réimplémenté). OpenSearch (optionnel) est celui de l'indexeur Wazuh, lu par `wazuh_client.py`.

## Choix à justifier à l'oral
- **Parsers purs** (`winlogs.py`, `pcap_analyzer.py`, `mitre.py`, `misp_client.py`) : sans base de données, donc testables seuls.
- **PCAP en Python standard** : fonctionne partout sans installer Wireshark ; TShark et Suricata sont utilisés en plus si présents.
- **Déduplication** par SHA-256 des captures et par clé (date, type, utilisateur, IP, message) pour les journaux : réimporter ne crée pas de doublons.
- **Réinitialisation par scénario** (`nettoyage.py`) : supprime proprement les tables liées (incidents, preuves, associations).
- **Rôles** : admin (comptes/équipements), L1 (triage), L2 (investigation), Responsable SOC (validation, clôture, rapports).
- **Moteur de corrélation** (`detection.py`) : 8 règles réglables sur les journaux déjà collectés, une seule passe à fenêtre
  glissante. Il complète Wazuh, il ne le remplace pas. Relancer le moteur ne duplique jamais une alerte.
- **Délais cibles** (`sla.py`) : prise en charge et résolution par gravité, valeurs dans `SLA_JSON`.
- **Interface sans dépendance externe** : pas de CDN, donc utilisable sur un réseau isolé, et une politique CSP stricte
  (aucun script dans les pages). Graphiques : `charts.js` ; graphe d'investigation : `graph.js`.
- **Actualisation** : l'écran interroge `/api/direct` toutes les 20 s. Plus simple que des WebSockets et suffisant pour une équipe ;
  cette requête ne prolonge pas la session.
- **Migration** : au démarrage, les colonnes manquantes sont ajoutées à une base de l'ancienne version, sans perte de données.

## Fichiers ajoutés
`detection.py`, `sla.py`, `workflow.py` (changements de statut), `playbooks.py`, `passation.py`, `recherche.py`, `regles.py`, `stats.py`,
`profil.py`, `totp.py`, `security.py`, `temps.py` (dates UTC), `demo.py`.
