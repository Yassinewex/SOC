"""Recherche globale et fiche d'enquête d'une adresse IP (tout ce que la plateforme sait d'elle)."""
import ipaddress
from collections import Counter
from datetime import timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required
from sqlalchemy import or_, func
from . import db
from .models import Alerte, Evenement, FluxReseau, IOC, Incident, Equipement, Ticket, incident_alertes
from .temps import maintenant
from .utils import contient, entier

bp = Blueprint("recherche", __name__)


def chercher(q, limite=8):
    """Résultats groupés : [(groupe, [dict(titre, detail, lien)])]."""
    q = q.strip()[:100]
    if len(q) < 2:
        return []
    num = entier(q.lstrip("#").upper().rsplit("-", 1)[-1]) if q.upper().startswith(("#", "INC-")) else None
    groupes = []

    def ajouter(nom, lignes):
        if lignes:
            groupes.append((nom, lignes))
    try:
        ip = str(ipaddress.ip_address(q))
        ajouter("Enquête", [dict(titre=f"Fiche d'enquête de {ip}", detail="Événements, alertes, flux et IOC réunis",
                                 lien=url_for("recherche.enquete", ip=ip))])
    except ValueError:
        pass
    cond = contient(Incident.titre, q) | contient(Incident.description, q)
    ajouter("Incidents", [dict(titre=f"{i.reference} — {i.titre}", detail=i.priorite, lien=url_for("incidents.detail", iid=i.id))
            for i in Incident.query.filter(cond | (Incident.id == num) if num else cond).order_by(Incident.id.desc()).limit(limite)])
    cond = or_(contient(Alerte.description, q), contient(Alerte.ip_concernee, q), contient(Alerte.utilisateur_concerne, q),
               func.upper(Alerte.technique_mitre) == q.upper(), Alerte.regle_id == q)
    ajouter("Alertes", [dict(titre=f"#{a.id} — {a.description}", detail=a.gravite, lien=url_for("alertes.detail", aid=a.id))
            for a in Alerte.query.filter(cond | (Alerte.id == num) if num and q.startswith("#") else cond)
            .order_by(Alerte.horodatage.desc()).limit(limite)])
    ajouter("Indicateurs (IOC)", [dict(titre=i.valeur, detail=i.menace or i.type, lien=url_for("threat_intel.liste", q=i.valeur))
            for i in IOC.query.filter(contient(IOC.valeur, q) | contient(IOC.menace, q)).limit(limite)])
    ajouter("Équipements", [dict(titre=e.nom, detail=e.adresse_ip, lien=url_for("equipements.detail", eid=e.id))
            for e in Equipement.query.filter(contient(Equipement.nom, q) | contient(Equipement.adresse_ip, q)).limit(limite)])
    ajouter("Tickets", [dict(titre=f"#{t.id} — {t.titre}", detail=t.statut, lien=url_for("tickets.liste"))
            for t in Ticket.query.filter(contient(Ticket.titre, q)).limit(limite)])
    ajouter("Comptes vus dans les journaux", [dict(titre=u, detail=f"{n} événement(s)", lien=url_for("logs.liste", utilisateur=u))
            for u, n in db.session.query(Evenement.utilisateur, func.count()).filter(contient(Evenement.utilisateur, q))
            .group_by(Evenement.utilisateur).order_by(func.count().desc()).limit(limite)])
    return groupes


@bp.route("/recherche")
@login_required
def page():
    q = request.args.get("q", "").strip()
    return render_template("recherche.html", q=q, groupes=chercher(q, 25))


@bp.route("/enquete")
@login_required
def enquete():
    try:
        ip = str(ipaddress.ip_address(request.args.get("ip", "").strip()))
    except ValueError:
        flash("Adresse IP invalide.", "warning")
        return redirect(url_for("recherche.page"))
    evts = Evenement.query.filter_by(ip_source=ip)
    premier, dernier = db.session.query(func.min(Evenement.horodatage), func.max(Evenement.horodatage)).filter(
        Evenement.ip_source == ip).one()
    alertes = Alerte.query.filter_by(ip_concernee=ip).order_by(Alerte.horodatage.desc()).limit(50).all()
    q_flux = FluxReseau.query.filter((FluxReseau.ip_src == ip) | (FluxReseau.ip_dst == ip))
    incidents = (Incident.query.join(incident_alertes, incident_alertes.c.incident_id == Incident.id)
                 .join(Alerte, Alerte.id == incident_alertes.c.alerte_id).filter(Alerte.ip_concernee == ip).distinct().all())
    vus = {i.id for i in incidents}
    incidents += [i for i in {f.incident for f in q_flux.filter(FluxReseau.incident_id.isnot(None))} if i.id not in vus]
    debut = maintenant().replace(minute=0, second=0, microsecond=0) - timedelta(hours=47)
    heures = Counter(int((h - debut).total_seconds() // 3600) for (h,) in db.session.query(Evenement.horodatage)
                     .filter(Evenement.ip_source == ip, Evenement.horodatage >= debut))
    return render_template(
        "enquete.html", ip=ip, premier=premier, dernier=dernier, nb_evts=evts.count(), alertes=alertes,
        flux=q_flux.order_by(FluxReseau.suspect.desc(), FluxReseau.analyse_le.desc()).limit(50).all(), nb_flux=q_flux.count(),
        evts=evts.order_by(Evenement.horodatage.desc()).limit(50).all(),
        types=db.session.query(Evenement.type_evenement, func.count()).filter_by(ip_source=ip)
        .group_by(Evenement.type_evenement).order_by(func.count().desc()).all(),
        comptes=db.session.query(Evenement.utilisateur, func.count()).filter(
            Evenement.ip_source == ip, Evenement.utilisateur.isnot(None))
        .group_by(Evenement.utilisateur).order_by(func.count().desc()).limit(10).all(),
        incidents=sorted(incidents, key=lambda i: -i.id), ioc=IOC.query.filter_by(valeur=ip).first(),
        equipement=Equipement.query.filter_by(adresse_ip=ip).first(), interne=ipaddress.ip_address(ip).is_private,
        serie=dict(labels=[(debut + timedelta(hours=i)).strftime("%d/%m %Hh") for i in range(48)],
                   series=[dict(nom="Événements", valeurs=[heures[i] for i in range(48)])]))
