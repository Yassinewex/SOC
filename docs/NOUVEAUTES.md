# Ce qui change par rapport à SOCManager

## Corrigé
| Problème | Conséquence |
|---|---|
| `pip install` échouait avec Python 3.14 | l'application ne s'installait pas |
| Serveur de débogage ouvert sur le réseau | exécution de code à distance |
| Clé secrète publique par défaut | n'importe qui pouvait fabriquer une session |
| PostgreSQL exposé avec un mot de passe par défaut | base accessible |
| Limite de connexion gardée en mémoire | contournable dès qu'il y a plusieurs processus |
| Un L1 pouvait modifier un incident clôturé | dossier validé altérable |
| Recherche d'IOC par sous-chaîne | 10.0.0.1 correspondait à 10.0.0.12 |
| Rapports ignorant le triage et l'API | chiffres faux |
| Champs numériques non contrôlés | erreurs 500 |
| Interface dépendante d'un CDN | inutilisable sur un réseau isolé |
| Alertes sans pagination, pas de page 404 ou 500, déconnexion par simple lien | confort et sécurité |

## Ajouté
- **Détection** : moteur de corrélation, 8 règles réglables, simulation.
- **Travail d'équipe** : délais cibles, notifications en direct, passation de quart, actions groupées, tableau des incidents.
- **Investigation** : fiche d'enquête d'une IP, recherche globale, graphe, fil d'incident, 6 playbooks, vérification des preuves.
- **Pilotage** : matrice ATT&CK, rapport par analyste, criticité des machines, exports CSV.
- **Comptes** : double authentification, jetons d'API, mot de passe provisoire, désactivation immédiate.
- **Interface** : nouveau design, thèmes sombre et clair, mobile, animations, clavier.
