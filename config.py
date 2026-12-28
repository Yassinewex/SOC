import json
import os


def _bool(nom, defaut="0"):
    return os.environ.get(nom, defaut) == "1"


class Config:
    # Vide ou valeur d'exemple : une clé aléatoire est créée dans instance/secret_key (voir app/security.py)
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    # PostgreSQL en production, ex : postgresql+psycopg2://soc:motdepasse@db:5432/soc
    # SQLite par défaut : instance/soc.db (ou socmanager.db, si une base de l'ancienne version est présente)
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or (
        "sqlite:///socmanager.db" if os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "instance", "socmanager.db"))
        else "sqlite:///soc.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _bool("SESSION_COOKIE_SECURE")  # 1 derrière HTTPS
    PERMANENT_SESSION_LIFETIME = int(os.environ.get("SESSION_MINUTES", "480")) * 60  # inactivité maximale
    TRUST_PROXY = _bool("TRUST_PROXY")  # 1 si un reverse proxy (nginx…) est placé devant
    LOGIN_MAX_ATTEMPTS = int(os.environ.get("LOGIN_MAX_ATTEMPTS", "5"))
    LOGIN_WINDOW_SECONDS = int(os.environ.get("LOGIN_WINDOW_SECONDS", "600"))
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 Mo max par envoi
    ALLOWED_EXTENSIONS = {
        "pcap", "pcapng", "log", "txt", "pdf", "eml", "evtx",
        "png", "jpg", "jpeg", "json", "csv", "zip"
    }

    # Délais cibles : {"critique": [minutes de prise en charge, heures de résolution], ...} ; vide = valeurs de app/sla.py
    SLA = json.loads(os.environ.get("SLA_JSON") or "null")

    # --- Connexion réelle à Wazuh (laisser vide pour rester en mode import de fichiers)
    # API Wazuh (agents) : https://<serveur>:55000
    WAZUH_API_URL = os.environ.get("WAZUH_API_URL", "")
    WAZUH_API_USER = os.environ.get("WAZUH_API_USER", "wazuh")
    WAZUH_API_PASSWORD = os.environ.get("WAZUH_API_PASSWORD", "")
    # Indexeur Wazuh (alertes, compatible OpenSearch) : https://<serveur>:9200
    WAZUH_INDEXER_URL = os.environ.get("WAZUH_INDEXER_URL", "")
    WAZUH_INDEXER_USER = os.environ.get("WAZUH_INDEXER_USER", "admin")
    WAZUH_INDEXER_PASSWORD = os.environ.get("WAZUH_INDEXER_PASSWORD", "")
    # Certificats auto-signés par défaut en laboratoire : mettre 1 pour vérifier le TLS
    WAZUH_VERIFY_TLS = _bool("WAZUH_VERIFY_TLS")
    WAZUH_ALERT_MIN_LEVEL = int(os.environ.get("WAZUH_ALERT_MIN_LEVEL", "3"))

    # --- Threat Intelligence MISP (laisser vide = mode démonstration hors-ligne, samples/misp_events.json)
    MISP_URL = os.environ.get("MISP_URL", "")
    MISP_KEY = os.environ.get("MISP_KEY", "")
    MISP_VERIFY_TLS = _bool("MISP_VERIFY_TLS")
