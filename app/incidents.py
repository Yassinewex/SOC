import hashlib
import os
import secrets
from flask import (Blueprint, render_template, redirect, url_for, request, flash, abort,
                   current_app, send_from_directory, jsonify)
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from . import db, mitre, nist, sla
from .models import (Incident, Commentaire, Piece, Historique, User, IOC, ActionNIST, GRAVITES, STATUTS_INCIDENT,
                     LIBELLE_STATUT_INCIDENT as LIBELLES, LIBELLE_GRAVITE, CATEGORIES, EDITEURS, INCIDENTS_OUVERTS)
from .audit import libelle_action
from .playbooks import PLAYBOOKS, suggere
from .temps import maintenant
from .utils import (roles_requis, journaliser, utilisateurs_assignables, utilisateur_assignable, entier, texte,
                    contient, reponse_csv)
from .workflow import notifier

bp = Blueprint("incidents", __name__, url_prefix="/incidents")


def _requete():
    a = request.args
    f = dict(statut=a.get("statut", ""), mes=a.get("mes") == "1", priorite=a.get("priorite", ""),
             categorie=a.get("categorie", ""), q=a.get("q", "").strip(), vue=a.get("vue", "liste"))
    q = Incident.query
    if f["statut"] == "ouverts":
        q = q.filter(Incident.statut.in_(INCIDENTS_OUVERTS))
    elif f["statut"]:
        q = q.filter_by(statut=f["statut"])
    for champ in ("priorite", "categorie"):
        if f[champ]:
            q = q.filter(getattr(Incident, champ) == f[champ])
    if f["mes"]:
        q = q.filter_by(assignee_id=current_user.id)
    if f["q"]:
        q = q.filter(contient(Incident.titre, f["q"]) | contient(Incident.description, f["q"]))
    return q.order_by(Incident.cree_le.desc(), Incident.id.desc()), f


@bp.route("/")
@login_required
def liste():
    q, f = _requete()
    colonnes = pag = None
    if f["vue"] == "tableau":
        tous = q.limit(400).all()
        colonnes = [(s, [i for i in tous if i.statut == s]) for s in STATUTS_INCIDENT]
    else:
        pag = q.paginate(page=request.args.get("page", 1, type=int), per_page=30, error_out=False)
    return render_template("incidents.html", pag=pag, colonnes=colonnes, statuts=STATUTS_INCIDENT, f=f,
                           users=utilisateurs_assignables(),
                           args={k: v for k, v in request.args.items() if k != "page" and v})


@bp.route("/export.csv")
@login_required
def export():
    lignes = _requete()[0].limit(20000).all()
    journaliser("export_csv", "incident", None, f"{len(lignes)} lignes")
    return reponse_csv("incidents.csv", ["Référence", "Titre", "Catégorie", "Priorité", "Statut", "Créé le (UTC)",
                                         "Résolu le", "Clôturé le", "Analyste", "Responsable", "Alertes", "SLA dépassé"],
                       ([i.reference, i.titre, CATEGORIES.get(i.categorie, i.categorie), i.priorite, LIBELLES[i.statut],
                         i.cree_le, i.resolu_le, i.cloture_le, i.assignee.nom_complet if i.assignee else "",
                         i.responsable.nom_complet if i.responsable else "", len(i.alertes),
                         "oui" if sla.incident(i)["depasse"] else "non"] for i in lignes))


@bp.route("/creer", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def creer():
    """Incident déclaré manuellement (appel d'un utilisateur, signalement externe…)."""
    f = request.form
    titre = texte(f, "titre", 200)
    if not titre:
        flash("Le titre est obligatoire.", "warning")
        return redirect(url_for("incidents.liste"))
    assignee = utilisateur_assignable(entier(f.get("assignee_id"))) or current_user
    inc = Incident(titre=titre, description=texte(f, "description") or None,
                   priorite=f.get("priorite") if f.get("priorite") in GRAVITES else "moyenne",
                   categorie=f.get("categorie") if f.get("categorie") in CATEGORIES else "autre",
                   createur_id=current_user.id, assignee_id=assignee.id)
    db.session.add(inc)
    db.session.flush()
    notifier(assignee.id, f"Incident {inc.reference} assigné : {titre}", f"/incidents/{inc.id}", "alerte", current_user)
    db.session.commit()
    journaliser("creation_incident", "incident", inc.id, "déclaration manuelle")
    flash(f"Incident {inc.reference} créé.", "success")
    return redirect(url_for("incidents.detail", iid=inc.id))


def _iocs(inc):
    """IOC liés directement, via les alertes, ou d'origine."""
    iocs = {i.id: i for i in list(inc.iocs_associes) + list(inc.iocs)}
    for a in inc.alertes:
        iocs.update({i.id: i for i in a.iocs})
    return iocs


def _chronologie(inc, histo):
    """Fil unique : détections, actions de l'équipe, commentaires et preuves."""
    fil = [dict(date=a.horodatage, genre="alerte", titre=a.description, qui=a.source_detection, gravite=a.gravite,
                lien=url_for("alertes.detail", aid=a.id)) for a in inc.alertes]
    fil += [dict(date=c.cree_le, genre="commentaire", titre=c.texte, qui=c.auteur.nom_complet) for c in inc.commentaires]
    fil += [dict(date=p.ajoute_le, genre="preuve", titre=f"Preuve : {p.nom_fichier}",
                 qui=p.ajoute_par.nom_complet if p.ajoute_par else "—") for p in inc.pieces]
    fil += [dict(date=h.horodatage, genre="action", titre=libelle_action(h.action), detail=h.details,
                 qui=h.utilisateur.nom_complet if h.utilisateur else "—")
            for h in histo if h.action not in ("commentaire", "ajout_preuve")]
    return sorted(fil, key=lambda e: e["date"], reverse=True)


@bp.route("/<int:iid>")
@login_required
def detail(iid):
    inc = db.get_or_404(Incident, iid)
    histo = (Historique.query.filter_by(objet="incident", objet_id=iid)
             .order_by(Historique.horodatage.desc()).all())
    iocs = _iocs(inc)
    techniques = {a.technique_mitre for a in inc.alertes if a.technique_mitre}
    techniques |= {i.technique_mitre for i in iocs.values() if i.technique_mitre}
    return render_template("incident_detail.html", inc=inc, fil=_chronologie(inc, histo),
                           iocs_incident=sorted(iocs.values(), key=lambda i: i.id),
                           iocs_libres=[i for i in IOC.query.order_by(IOC.valeur).all() if i.id not in iocs],
                           techniques=sorted(techniques), mitre=mitre, statuts=STATUTS_INCIDENT,
                           users=utilisateurs_assignables(), nist=nist.synthese(inc), phases_nist=nist.PHASES_LIBELLES,
                           statuts_action=nist.STATUTS_ACTION, playbooks=PLAYBOOKS, playbook_suggere=suggere(inc),
                           l2=User.query.filter_by(role="analyste_l2", actif=True).order_by(User.nom_complet).all())


@bp.route("/<int:iid>/graphe.json")
@login_required
def graphe(iid):
    """Entités de l'incident et leurs relations, pour le graphe d'investigation."""
    inc = db.get_or_404(Incident, iid)
    noeuds, liens = {}, {}

    def noeud(genre, valeur, libelle=None, lien=None):
        cle = f"{genre}:{valeur}"
        noeuds.setdefault(cle, dict(id=cle, genre=genre, libelle=str(libelle or valeur)[:40], lien=lien))
        return cle

    def relier(a, b, nom):
        if a and b and a != b:
            liens.setdefault((a, b, nom), dict(de=a, vers=b, nom=nom, poids=0))["poids"] += 1

    centre = noeud("incident", inc.id, inc.reference)
    for a in inc.alertes:
        ip = noeud("ip", a.ip_concernee, lien=url_for("recherche.enquete", ip=a.ip_concernee)) if a.ip_concernee else None
        machine = (noeud("machine", a.equipement.nom, lien=url_for("equipements.detail", eid=a.equipement_id))
                   if a.equipement else None)
        compte = noeud("compte", a.utilisateur_concerne) if a.utilisateur_concerne else None
        relier(ip, machine, "cible")
        relier(compte, machine or ip, "compte visé")
        relier(centre, machine or ip or compte, "concerne")
        if a.technique_mitre:
            t = noeud("technique", a.technique_mitre, lien=url_for("alertes.liste", technique=a.technique_mitre))
            relier(ip or machine or centre, t, "technique")
    for f in inc.flux_reseau:
        src = noeud("ip", f.ip_src, lien=url_for("recherche.enquete", ip=f.ip_src))
        dst = noeud("ip", f.ip_dst, lien=url_for("recherche.enquete", ip=f.ip_dst))
        relier(src, dst, f"{f.protocole}/{f.port_dst or '*'}")
        relier(centre, src, "concerne")
    for i in _iocs(inc).values():
        if i.type == "ip" and f"ip:{i.valeur}" in noeuds:
            noeuds[f"ip:{i.valeur}"]["ioc"] = True
        else:
            relier(centre, noeud("ioc", i.valeur), "IOC")
    return jsonify(noeuds=list(noeuds.values()), liens=list(liens.values()))


def _verrou(inc):
    if inc.verrouille:
        flash("Incident clôturé : le dossier est en lecture seule.", "warning")
        return True
    return False


@bp.route("/<int:iid>/mettre-a-jour", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def mettre_a_jour(iid):
    inc = db.get_or_404(Incident, iid)
    f = request.form
    retour = redirect(url_for("incidents.detail", iid=iid))
    if _verrou(inc):
        return retour
    nouveau, audit = f.get("statut"), []
    if nouveau in STATUTS_INCIDENT and nouveau != inc.statut:
        if nouveau == "cloture":
            probleme = None
            if current_user.role != "responsable_soc":
                probleme = "Seul le Responsable SOC peut clôturer un incident (validation)."
            elif inc.statut != "resolu":
                probleme = "L'incident doit d'abord être au statut « Résolu »."
            elif nist.verification_cloture(inc):
                probleme = f"Clôture impossible : {nist.verification_cloture(inc)}"
            if probleme:
                flash(probleme, "warning")
                return retour
            inc.cloture_le = maintenant()
        inc.resolu_le = (inc.resolu_le or maintenant()) if nouveau in ("resolu", "cloture") else None
        audit.append(("changement_statut", f"{LIBELLES[inc.statut]} → {LIBELLES[nouveau]}"))
        inc.statut = nouveau
    if f.get("priorite") in GRAVITES and f["priorite"] != inc.priorite:
        audit.append(("changement_priorite", f"{LIBELLE_GRAVITE.get(inc.priorite)} → {LIBELLE_GRAVITE[f['priorite']]}"))
        inc.priorite = f["priorite"]
    if f.get("categorie") in CATEGORIES and f["categorie"] != inc.categorie:
        audit.append(("changement_categorie", CATEGORIES[f["categorie"]]))
        inc.categorie = f["categorie"]
    for champ in ("assignee_id", "responsable_id"):
        if champ not in f:
            continue
        cible = utilisateur_assignable(entier(f.get(champ))) if f.get(champ) else None
        if f.get(champ) and not cible:
            flash("Utilisateur invalide (inexistant, désactivé ou administrateur).", "warning")
            continue
        val = cible.id if cible else None
        if val != getattr(inc, champ):
            setattr(inc, champ, val)
            audit.append((f"changement_{champ[:-3]}", cible.nom_complet if cible else "personne"))
            notifier(val, f"Incident {inc.reference} : vous êtes "
                          f"{'analyste assigné' if champ == 'assignee_id' else 'responsable'}", f"/incidents/{iid}",
                     "alerte", current_user)
    db.session.commit()
    for act, det in audit:
        journaliser(act, "incident", iid, det)
    if audit:
        flash("Incident mis à jour.", "success")
    return retour


@bp.route("/<int:iid>/rouvrir", methods=["POST"])
@login_required
@roles_requis("responsable_soc")
def rouvrir(iid):
    inc = db.get_or_404(Incident, iid)
    motif = texte(request.form, "motif", 500)
    if not inc.verrouille:
        flash("Cet incident n'est pas clôturé.", "info")
    elif not motif:
        flash("Indiquez le motif de réouverture.", "warning")
    else:
        inc.statut, inc.cloture_le, inc.resolu_le = "en_investigation", None, None
        db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id, texte=f"Réouverture : {motif}"))
        notifier(inc.assignee_id, f"Incident {inc.reference} rouvert : {motif}", f"/incidents/{iid}", "alerte", current_user)
        journaliser("reouverture", "incident", iid, motif)
        flash("Incident rouvert.", "success")
    return redirect(url_for("incidents.detail", iid=iid))


@bp.route("/<int:iid>/escalader", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def escalader(iid):
    inc = db.get_or_404(Incident, iid)
    retour = redirect(url_for("incidents.detail", iid=iid))
    if _verrou(inc):
        return retour
    cible = db.session.get(User, entier(request.form.get("assignee_id")) or 0)
    if not cible or cible.role != "analyste_l2" or not cible.actif:
        flash("Choisissez un analyste L2 pour l'escalade.", "warning")
        return retour
    inc.statut, inc.assignee_id, inc.resolu_le = "escalade", cible.id, None
    motif = texte(request.form, "motif", 500)
    db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id,
                               texte=f"Escalade vers {cible.nom_complet} (L2)." + (f" Motif : {motif}" if motif else "")))
    notifier(cible.id, f"Incident {inc.reference} escaladé par {current_user.nom_complet} : {inc.titre}",
             f"/incidents/{iid}", "critique" if inc.priorite == "critique" else "alerte", current_user)
    db.session.commit()
    journaliser("escalade", "incident", iid, f"vers {cible.username}")
    flash("Incident escaladé vers le niveau L2.", "success")
    return retour


@bp.route("/<int:iid>/commenter", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def commenter(iid):
    inc = db.get_or_404(Incident, iid)
    contenu = texte(request.form, "texte")
    if contenu and not _verrou(inc):
        db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id, texte=contenu))
        notifier(inc.assignee_id, f"{current_user.nom_complet} a commenté {inc.reference}", f"/incidents/{iid}#fil",
                 "info", current_user)
        db.session.commit()
        journaliser("commentaire", "incident", iid)
    return redirect(url_for("incidents.detail", iid=iid) + "#fil")


# ------------------------------------------------------------------- preuves
def _dossier(iid):
    d = os.path.join(current_app.instance_path, "uploads", str(iid))
    os.makedirs(d, exist_ok=True)
    return d


def _empreinte(chemin):
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        for bloc in iter(lambda: f.read(1 << 20), b""):
            h.update(bloc)
    return h.hexdigest()


@bp.route("/<int:iid>/piece", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def ajouter_piece(iid):
    inc = db.get_or_404(Incident, iid)
    retour = redirect(url_for("incidents.detail", iid=iid) + "#preuves")
    fichier = request.files.get("fichier")
    if _verrou(inc):
        return retour
    if not fichier or not fichier.filename:
        flash("Aucun fichier sélectionné.", "warning")
        return retour
    nom = (secure_filename(fichier.filename) or "preuve")[-200:]
    ext = nom.rsplit(".", 1)[-1].lower() if "." in nom else ""
    autorisees = current_app.config.get("ALLOWED_EXTENSIONS", set())
    if ext not in autorisees:
        flash(f"Extension non autorisée (.{ext}). Placez le fichier dans une archive .zip.", "danger")
        return retour
    stockage = f"{secrets.token_hex(8)}_{nom}"
    chemin = os.path.join(_dossier(iid), stockage)
    fichier.save(chemin)
    p = Piece(incident_id=iid, nom_fichier=nom, chemin=stockage, ajoute_par_id=current_user.id,
              sha256=_empreinte(chemin), taille=os.path.getsize(chemin))
    db.session.add(p)
    db.session.commit()
    journaliser("ajout_preuve", "incident", iid, f"{nom} (SHA-256 {p.sha256})")
    flash("Preuve ajoutée, empreinte SHA-256 enregistrée.", "success")
    return retour


@bp.route("/piece/<int:pid>")
@login_required
def telecharger_piece(pid):
    p = db.get_or_404(Piece, pid)
    if not os.path.isfile(os.path.join(_dossier(p.incident_id), p.chemin)):
        abort(404)
    journaliser("consultation_preuve", "incident", p.incident_id, p.nom_fichier)
    return send_from_directory(_dossier(p.incident_id), p.chemin, as_attachment=True, download_name=p.nom_fichier)


@bp.route("/piece/<int:pid>/verifier", methods=["POST"])
@login_required
def verifier_piece(pid):
    p = db.get_or_404(Piece, pid)
    chemin = os.path.join(_dossier(p.incident_id), p.chemin)
    if not os.path.isfile(chemin):
        etat, cat = "fichier absent du serveur", "danger"
    elif not p.sha256:
        etat, cat = "aucune empreinte enregistrée au dépôt (preuve ancienne)", "warning"
    elif _empreinte(chemin) == p.sha256:
        etat, cat = "intègre, empreinte identique à celle du dépôt", "success"
    else:
        etat, cat = "ALTÉRÉE, l'empreinte ne correspond plus", "danger"
    journaliser("verification_preuve", "incident", p.incident_id, f"{p.nom_fichier} : {etat}")
    flash(f"{p.nom_fichier} : {etat}.", cat)
    return redirect(url_for("incidents.detail", iid=p.incident_id) + "#preuves")


# ------------------------------------------------------ Threat Intelligence
@bp.route("/<int:iid>/ioc/lier", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def lier_ioc(iid):
    inc = db.get_or_404(Incident, iid)
    retour = redirect(url_for("incidents.detail", iid=iid) + "#renseignement")
    if _verrou(inc):
        return retour
    ioc = db.session.get(IOC, entier(request.form.get("ioc_id")) or 0)
    if not ioc:
        flash("Choisissez un IOC.", "warning")
        return retour
    if ioc not in inc.iocs_associes:
        inc.iocs_associes.append(ioc)
    conclusion = texte(request.form, "conclusion", 2000)
    if conclusion:
        t = f"Conclusion Threat Intelligence sur {ioc.valeur} ({ioc.type}) : {conclusion}"
        if ioc.technique_mitre:
            t += f" — ATT&CK {mitre.libelle(ioc.technique_mitre)}"
        db.session.add(Commentaire(incident_id=iid, auteur_id=current_user.id, texte=t))
    db.session.commit()
    journaliser("association_ioc", "incident", iid, ioc.valeur)
    flash(f"IOC {ioc.valeur} associé à l'incident.", "success")
    return retour


@bp.route("/<int:iid>/ioc/<int:ioc_id>/delier", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def delier_ioc(iid, ioc_id):
    inc = db.get_or_404(Incident, iid)
    ioc = db.get_or_404(IOC, ioc_id)
    if not _verrou(inc) and ioc in inc.iocs_associes:
        inc.iocs_associes.remove(ioc)
        db.session.commit()
        journaliser("dissociation_ioc", "incident", iid, ioc.valeur)
    return redirect(url_for("incidents.detail", iid=iid) + "#renseignement")


@bp.route("/<int:iid>/playbook", methods=["POST"])
@login_required
@roles_requis(*EDITEURS)
def appliquer_playbook(iid):
    inc = db.get_or_404(Incident, iid)
    retour = redirect(url_for("incidents.detail", iid=iid) + "#nist")
    cle = request.form.get("playbook")
    if _verrou(inc):
        return retour
    if cle not in PLAYBOOKS:
        flash("Choisissez un playbook.", "warning")
        return retour
    deja = {(a.phase, a.description) for a in inc.actions_nist}
    responsable = inc.assignee_id or current_user.id
    ajouts = [ActionNIST(incident_id=iid, phase=ph, description=d, responsable_id=responsable)
              for ph, d in PLAYBOOKS[cle]["actions"] if (ph, d) not in deja]
    db.session.add_all(ajouts)
    inc.playbook = cle
    db.session.commit()
    journaliser("application_playbook", "incident", iid, f"{PLAYBOOKS[cle]['nom']} ({len(ajouts)} actions)")
    flash(f"Playbook « {PLAYBOOKS[cle]['nom']} » appliqué : {len(ajouts)} action(s) ajoutée(s)." if ajouts
          else "Toutes les actions de ce playbook sont déjà dans le plan.", "success" if ajouts else "info")
    return retour
