"""Dates : toute l'application stocke et compare de l'UTC naïf."""
from datetime import datetime, timezone


def maintenant():
    return datetime.now(timezone.utc).replace(tzinfo=None)
