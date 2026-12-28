"""Intégration Suricata / TShark (Module 5) : import d'eve.json, exécution optionnelle des outils s'ils sont installés."""
import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from .temps import maintenant
from . import db
from .models import FluxReseau, Alerte, Evenement, Equipement
from .mitre import RE_TECH, suggerer
from .workflow import notifier_critiques

GRAVITE_SURICATA = {1: "critique", 2: "elevee", 3: "moyenne"}


def suricata_disponible():
    return shutil.which("suricata") is not None


def tshark_disponible():
    return shutil.which("tshark") is not None


def executer_suricata(data, timeout=120):
    """Rejoue un PCAP dans Suricata (mode hors-ligne) et retourne le contenu d'eve.json."""
    with tempfile.TemporaryDirectory() as d:
        chemin = os.path.join(d, "capture.pcap")
        with open(chemin, "wb") as f:
            f.write(data)
        subprocess.run([shutil.which("suricata"), "-r", chemin, "-l", d, "-k", "none"],
                       capture_output=True, timeout=timeout, check=False)
        eve = os.path.join(d, "eve.json")
        return open(eve, encoding="utf-8", errors="replace").read() if os.path.exists(eve) else ""


def hierarchie_tshark(data, timeout=60):
    """Hiérarchie des protocoles vue par TShark (texte)."""
    with tempfile.TemporaryDirectory() as d:
        chemin = os.path.join(d, "capture.pcap")
        with open(chemin, "wb") as f:
            f.write(data)
        r = subprocess.run([shutil.which("tshark"), "-r", chemin, "-q", "-z", "io,phs"],
                           capture_output=True, text=True, timeout=timeout, check=False)
        return (r.stdout or r.stderr)[:4000]


def _technique(info):
    """Technique ATT&CK fournie par la signature (metadata), sinon déduite de son intitulé."""
    for v in (info.get("metadata") or {}).get("mitre_technique_id", []) if isinstance(info.get("metadata"), dict) else []:
        if RE_TECH.match(str(v)):
            return str(v)
    return suggerer(info.get("signature"))


def _port(v):
    return v if isinstance(v, int) and 0 <= v <= 65535 else None


def _date(ev):
    from .collecte import parse_iso
    return parse_iso(ev.get("timestamp")) or maintenant()


def importer_eve(texte, nom, capture=None):
    """Crée flux + alertes + événements à partir d'un eve.json. Retourne le nombre d'alertes importées."""
    par_ip = {}
    for e in Equipement.query.all():
        par_ip.setdefault(e.adresse_ip, e)
    creees = []
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if not ligne:
            continue
        try:
            ev = json.loads(ligne)
        except json.JSONDecodeError:
            continue
        if not isinstance(ev, dict) or ev.get("event_type") != "alert":
            continue
        info = ev["alert"] if isinstance(ev.get("alert"), dict) else {}
        sig = str(info.get("signature") or "Alerte Suricata")[:255]
        ip_src, ip_dst = str(ev.get("src_ip") or "0.0.0.0")[:45], str(ev.get("dest_ip") or "0.0.0.0")[:45]
        proto = str(ev.get("proto") or "TCP").upper()[:16]
        dt = _date(ev)
        eq = par_ip.get(ip_dst) or par_ip.get(ip_src)
        db.session.add(FluxReseau(fichier_source=nom, protocole=proto, ip_src=ip_src, ip_dst=ip_dst,
                                  port_src=_port(ev.get("src_port")), port_dst=_port(ev.get("dest_port")), suspect=True,
                                  motif=f"Suricata : {sig}", signature_suricata=sig, analyse_le=dt,
                                  capture_id=capture.id if capture else None))
        creees.append(Alerte(horodatage=dt, source_detection="suricata", regle_id=str(info.get("signature_id") or "")[:40],
                              description=f"[Suricata] {sig} ({ip_src} -> {ip_dst})", ip_concernee=ip_src,
                              gravite=GRAVITE_SURICATA.get(info.get("severity", 2), "faible"), technique_mitre=_technique(info),
                              equipement_id=eq.id if eq else None))
        db.session.add(Evenement(horodatage=dt, source="suricata", type_evenement="alerte_ids", ip_source=ip_src,
                                 message=f"{sig} {ip_src}:{ev.get('src_port')} -> {ip_dst}:{ev.get('dest_port')}",
                                 equipement_id=eq.id if eq else None))
    db.session.add_all(creees)
    notifier_critiques(creees)
    return len(creees)
