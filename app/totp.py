"""Double authentification TOTP (RFC 6238) — compatible Google Authenticator, FreeOTP, Aegis… Bibliothèque standard."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

PAS = 30


def nouveau_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code(secret, pas):
    cle = base64.b32decode(secret)
    h = hmac.new(cle, struct.pack(">Q", pas), hashlib.sha1).digest()
    i = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[i:i + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def verifier(secret, saisie, dernier_pas=0, instant=None):
    """Retourne le pas de temps accepté, ou None. Tolère ±30 s d'écart d'horloge et refuse un code déjà utilisé."""
    saisie = "".join(c for c in (saisie or "") if c in "0123456789")
    if not secret or len(saisie) != 6:
        return None
    courant = int((instant if instant is not None else time.time()) // PAS)
    for pas in (courant - 1, courant, courant + 1):
        if pas > (dernier_pas or 0) and hmac.compare_digest(code(secret, pas), saisie):
            return pas
    return None


def uri(secret, compte, emetteur="SOC"):
    return f"otpauth://totp/{quote(emetteur)}:{quote(compte)}?secret={secret}&issuer={quote(emetteur)}"


def qr_svg(texte):
    """QR code en SVG : une seule balise path, colorée par la page."""
    from reportlab.graphics.barcode.qr import QrCodeWidget
    w = QrCodeWidget(texte, barLevel="M")
    w.qr.make()
    n = w.qr.getModuleCount()
    d = "".join(f"M{c + 2} {l + 2}h1v1h-1z" for l in range(n) for c in range(n) if w.qr.isDark(l, c))
    return (f'<svg viewBox="0 0 {n + 4} {n + 4}" class="qr" role="img" aria-label="QR code de configuration">'
            f'<rect width="100%" height="100%" fill="#fff"/><path d="{d}" fill="#000"/></svg>')
