"""Génération des rapports PDF (reportlab). Les textes passent par _t() : Helvetica ne
couvre que le Latin-1, donc les symboles hors jeu (→, guillemets typographiques...) sont
remplacés et les caractères XML échappés pour Paragraph."""
import io
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether)
from reportlab.graphics.shapes import Drawing, Rect, String, Line
from .audit import libelle_action
from .models import LIBELLE_GRAVITE, LIBELLE_STATUT_INCIDENT, CATEGORIES
from .nist import PHASES_LIBELLES

REMPLACEMENTS = {"→": "->", "←": "<-", "’": "'", "‘": "'", "“": '"', "”": '"',
                 "–": "-", "—": "-", "…": "...", "\u00a0": " ", "≥": ">=", "≤": "<="}
SOMBRE = colors.HexColor("#101b2d")
ACCENT = colors.HexColor("#257de0")
COULEUR_GRAVITE = {"critique": "#c92a4b", "elevee": "#ec7440", "moyenne": "#fbb315", "faible": "#8593a8"}
GRIS = colors.HexColor("#f1f3f5")


def _brut(valeur):
    s = "—" if valeur is None or valeur == "" else str(valeur)
    for k, v in REMPLACEMENTS.items():
        s = s.replace(k, v)
    return s.encode("latin-1", "replace").decode("latin-1")


def _t(valeur):
    return escape(_brut(valeur)).replace("\n", "<br/>")


def _styles():
    base = getSampleStyleSheet()
    return dict(
        titre=ParagraphStyle("t", parent=base["Title"], fontSize=20, textColor=SOMBRE, spaceAfter=4),
        sous=ParagraphStyle("s", parent=base["Normal"], fontSize=10, textColor=colors.grey, spaceAfter=10),
        h2=ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, textColor=SOMBRE,
                          spaceBefore=12, spaceAfter=6, keepWithNext=1),
        h3=ParagraphStyle("h3", parent=base["Heading3"], fontSize=11, textColor=SOMBRE,
                          spaceBefore=8, spaceAfter=4, keepWithNext=1),
        txt=ParagraphStyle("p", parent=base["Normal"], fontSize=9.5, leading=13),
        cell=ParagraphStyle("c", parent=base["Normal"], fontSize=8.5, leading=10.5),
        cellb=ParagraphStyle("cb", parent=base["Normal"], fontSize=8.5, leading=10.5,
                             fontName="Helvetica-Bold", textColor=colors.white),
        note=ParagraphStyle("n", parent=base["Normal"], fontSize=8, textColor=colors.grey, leading=10),
    )


def _tableau(entetes, lignes, largeurs, st):
    """Tableau avec retour à la ligne dans les cellules ; ligne vide si aucune donnée."""
    data = [[Paragraph(_t(e), st["cellb"]) for e in entetes]]
    for l in lignes:
        data.append([Paragraph(_t(c), st["cell"]) for c in l])
    if not lignes:
        data.append([Paragraph("Aucune donnée.", st["cell"])] + [""] * (len(entetes) - 1))
    t = Table(data, colWidths=largeurs, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SOMBRE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, GRIS]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def _barres(lignes, largeur, couleurs=None):
    """Barres horizontales : [(libellé, valeur)], valeur écrite au bout de chaque barre."""
    h, maxi = 18, max([v for _, v in lignes] + [1])
    d = Drawing(largeur, h * len(lignes) + 4)
    for k, (nom, v) in enumerate(lignes):
        y = h * (len(lignes) - 1 - k) + 4
        d.add(String(0, y + 3, _brut(nom)[:34], fontName="Helvetica", fontSize=8.5, fillColor=SOMBRE))
        d.add(Rect(largeur * 0.32, y, max(1, (largeur * 0.60) * v / maxi), 11, strokeColor=None, strokeWidth=0,
                   fillColor=colors.HexColor(couleurs[k]) if couleurs else ACCENT))
        d.add(String(largeur * 0.32 + (largeur * 0.60) * v / maxi + 5, y + 3, str(v), fontName="Helvetica-Bold",
                     fontSize=8.5, fillColor=SOMBRE))
    return d


def _colonnes(labels, valeurs, largeur, hauteur=110):
    """Histogramme vertical du volume dans le temps."""
    d, maxi, n = Drawing(largeur, hauteur + 22), max(valeurs + [1]), max(1, len(valeurs))
    pas = largeur / n
    d.add(Line(0, 14, largeur, 14, strokeColor=colors.lightgrey, strokeWidth=0.6))
    for k, v in enumerate(valeurs):
        x, haut = k * pas, hauteur * 0.86 * v / maxi
        if v:
            d.add(Rect(x + pas * 0.14, 14, min(24, pas * 0.72), haut, strokeColor=None, strokeWidth=0, fillColor=ACCENT))
        if v == maxi:
            d.add(String(x + pas * 0.14, 14 + haut + 3, str(v), fontName="Helvetica-Bold", fontSize=8, fillColor=SOMBRE))
        if k % max(1, n // 8) == 0:
            d.add(String(x + pas * 0.14, 3, labels[k], fontName="Helvetica", fontSize=7, fillColor=colors.grey))
    return d


def _pied(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(ACCENT)
    canvas.rect(0, A4[1] - 0.35 * cm, A4[0], 0.35 * cm, stroke=0, fill=1)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(2 * cm, 1.2 * cm, "SOC - document confidentiel")
    canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {doc.page}")
    canvas.restoreState()


def _construire(elements, titre):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=1.8 * cm, bottomMargin=2 * cm, title=_t(titre), author="SOC")
    doc.build(elements, onFirstPage=_pied, onLaterPages=_pied)
    return buf.getvalue()


def _heures(h):
    from .rapports import fmt_duree
    return fmt_duree(h)


def _pct(v):
    return "—" if v is None else f"{v:.0f} %"


# ------------------------------------------------------------- rapport global
def rapport_global(d):
    st = _styles()
    W = A4[0] - 4 * cm
    e = [Paragraph("Rapport d'activité du SOC", st["titre"]),
         Paragraph(_t(f"Période : {d['debut']:%d/%m/%Y} au {d['genere_le']:%d/%m/%Y} ({d['jours']} jours) - "
                      f"généré le {d['genere_le']:%d/%m/%Y %H:%M} UTC"), st["sous"])]

    e.append(Paragraph("Synthèse", st["h2"]))
    e.append(_tableau(["Indicateur", "Valeur"], [
        ["Alertes détectées", d["nb_alertes"]],
        ["Alertes qualifiées (traitées + faux positifs)", d["nb_qualifiees"]],
        ["Faux positifs", f"{d['faux_positifs']} ({_pct(d['taux_fp'])} des alertes qualifiées)"],
        ["Incidents créés", d["nb_incidents_crees"]],
        ["Incidents traités (clôturés)", d["nb_clotures"]],
        ["Incidents actuellement ouverts", d["nb_ouverts"]],
        ["Temps moyen de prise en charge (MTTA)", _heures(d["mtta_h"])],
        ["Temps moyen de traitement (MTTR)", _heures(d["mttr_h"])],
        ["Délais cibles (SLA) respectés", _pct(d["sla_pct"])],
    ], [W * 0.62, W * 0.38], st))
    e.append(Spacer(1, 4))
    e.append(Paragraph("MTTA = moyenne (prise en charge - réception) des alertes. MTTR = moyenne (clôture - création) des incidents clôturés sur la période.", st["note"]))

    e.append(Paragraph("Alertes par gravité", st["h2"]))
    ordre = list(zip(LIBELLE_GRAVITE, d["par_gravite"]))[::-1]
    e.append(_barres([(LIBELLE_GRAVITE[g], n) for g, n in ordre], W, [COULEUR_GRAVITE[g] for g, _ in ordre]))
    ev = d["evolution"]
    e.append(KeepTogether([Paragraph("Volume d'alertes", st["h2"]), _colonnes(ev["labels"], ev["series"][0]["valeurs"], W)]))

    e.append(Paragraph("Respect des délais cibles (SLA)", st["h2"]))
    e.append(_tableau(["Gravité", "Prise en charge (cible)", "Alertes dans les délais", "Résolution (cible)", "Incidents dans les délais"],
                      [[b["libelle"], _heures(b["cible_alerte_h"]), f"{b['alertes_ok']} / {b['alertes']}",
                        _heures(b["cible_incident_h"]), f"{b['incidents_ok']} / {b['incidents']}"] for b in d["sla"]],
                      [W * 0.16, W * 0.21, W * 0.21, W * 0.21, W * 0.21], st))

    e.append(Paragraph("Statistiques par analyste", st["h2"]))
    e.append(_tableau(
        ["Analyste", "Rôle", "Qualifiées", "Faux positifs", "Délai qualif.",
         "En cours", "Clôturés", "MTTR", "Escal."],
        [[l["nom"], l["role"], l["alertes_qualifiees"], f"{l['faux_positifs']} ({_pct(l['taux_fp'])})",
          _heures(l["delai_qualif_h"]), l["incidents_en_cours"], l["incidents_clotures"],
          _heures(l["mttr_h"]), l["escalades"]] for l in d["analystes"]],
        [W * 0.15, W * 0.12, W * 0.11, W * 0.12, W * 0.11, W * 0.09, W * 0.11, W * 0.11, W * 0.08], st))

    e.append(Paragraph("Types d'incidents rencontrés", st["h2"]))
    e.append(_tableau(["Technique MITRE ATT&CK", "Intitulé", "Incidents"],
                      [[t["code"], t["nom"], t["nb"]] for t in d["types"]],
                      [W * 0.25, W * 0.55, W * 0.20], st))
    if d["par_priorite"]:
        e.append(Paragraph("MTTR par priorité", st["h3"]))
        e.append(_tableau(["Priorité", "Incidents clôturés", "MTTR"],
                          [[p["libelle"], p["nb"], _heures(p["mttr_h"])]
                           for p in d["par_priorite"]], [W * 0.34, W * 0.33, W * 0.33], st))

    if d["top_regles_fp"]:
        e.append(Paragraph("Règles générant le plus de faux positifs", st["h3"]))
        e.append(_tableau(["Règle", "Description", "Occurrences"],
                          [[r["regle"], r["description"], r["nb"]] for r in d["top_regles_fp"]],
                          [W * 0.15, W * 0.67, W * 0.18], st))

    e.append(Paragraph("Mesures correctives mises en oeuvre (actions NIST validées)", st["h2"]))
    e.append(_tableau(["Incident", "Phase", "Mesure", "Preuve"],
                      [[f"#{m['incident']}", m["phase"], m["description"], m["preuve"]]
                       for m in d["mesures"]],
                      [W * 0.10, W * 0.20, W * 0.40, W * 0.30], st))

    reco = [Paragraph("Recommandations de sécurité", st["h2"])]
    reco += [Paragraph("• " + _t(r), st["txt"]) for r in d["recommandations"]]
    reco.append(Spacer(1, 4))
    reco.append(Paragraph("Suggestions générées automatiquement à partir des indicateurs de la période ; "
                          "elles doivent être validées par le Responsable SOC.", st["note"]))
    e.append(KeepTogether(reco))
    return _construire(e, "Rapport d'activité du SOC")


# ----------------------------------------------------------- rapport d'incident
def rapport_incident(inc, phases, validations, historique, duree_h, complet, libelles_statut):
    st = _styles()
    W = A4[0] - 4 * cm
    e = [Paragraph(_t(f"Rapport de réponse à incident {inc.reference}"), st["titre"]),
         Paragraph(_t(inc.titre), st["sous"])]
    if not complet:
        e.append(Paragraph("<b>Dossier NIST incomplet : état intermédiaire.</b>", st["txt"]))
    e.append(Spacer(1, 6))
    e.append(_tableau(["Champ", "Valeur"], [
        ["Statut", LIBELLE_STATUT_INCIDENT.get(inc.statut, inc.statut)],
        ["Priorité", LIBELLE_GRAVITE.get(inc.priorite, inc.priorite)],
        ["Catégorie", CATEGORIES.get(inc.categorie, inc.categorie)], ["Phase NIST", PHASES_LIBELLES.get(inc.phase_nist, inc.phase_nist)],
        ["Créé le", f"{inc.cree_le:%d/%m/%Y %H:%M} UTC par {inc.createur.nom_complet if inc.createur else '—'}"],
        ["Clôturé le", f"{inc.cloture_le:%d/%m/%Y %H:%M} UTC" if inc.cloture_le else "—"],
        ["Durée de traitement", f"{_heures(duree_h)}{'' if inc.cloture_le else ' (en cours)'}"],
        ["Analyste / Responsable", f"{inc.assignee.nom_complet if inc.assignee else '—'} / "
                                   f"{inc.responsable.nom_complet if inc.responsable else '—'}"],
    ], [W * 0.30, W * 0.70], st))

    e.append(Paragraph("Description", st["h2"]))
    e.append(Paragraph(_t(inc.description), st["txt"]))

    e.append(Paragraph(f"Alertes associées ({len(inc.alertes)})", st["h2"]))
    e.append(_tableau(["#", "Date", "Source", "Description", "IP", "Gravité", "MITRE"],
                      [[a.id, f"{a.horodatage:%d/%m %H:%M}", a.source_detection, a.description,
                        a.ip_concernee, LIBELLE_GRAVITE.get(a.gravite, a.gravite), a.technique_mitre] for a in inc.alertes],
                      [W * 0.06, W * 0.12, W * 0.10, W * 0.36, W * 0.14, W * 0.11, W * 0.11], st))

    e.append(Paragraph("Réponse selon le cycle NIST", st["h2"]))
    for i, p in enumerate(phases, 1):
        bloc = [Paragraph(_t(f"{i}. {p['libelle']} ({p['validees']}/{p['total']} validées)"), st["h3"]),
                _tableau(["Action", "Responsable", "Statut", "Preuve / résultat"],
                         [[a.description, a.responsable.nom_complet if a.responsable else "—",
                           libelles_statut.get(a.statut, a.statut), a.preuve] for a in p["actions"]],
                         [W * 0.38, W * 0.17, W * 0.12, W * 0.33], st)]
        e.append(KeepTogether(bloc))

    e.append(Paragraph("Validations", st["h2"]))
    e.append(_tableau(["Date", "Validé par", "Détail"],
                      [[f"{v.horodatage:%d/%m/%Y %H:%M}", v.utilisateur.nom_complet if v.utilisateur else "—",
                        v.details] for v in validations], [W * 0.22, W * 0.25, W * 0.53], st))
    e.append(Paragraph("Preuves jointes", st["h2"]))
    e.append(_tableau(["Fichier", "Ajouté le", "Empreinte SHA-256"],
                      [[p.nom_fichier, f"{p.ajoute_le:%d/%m/%Y %H:%M}", p.sha256] for p in inc.pieces],
                      [W * 0.28, W * 0.20, W * 0.52], st))
    iocs = {i.id: i for i in list(inc.iocs_associes) + [i for a in inc.alertes for i in a.iocs]}
    if iocs:
        e.append(Paragraph("Indicateurs de compromission", st["h2"]))
        e.append(_tableau(["Type", "Valeur", "Menace", "Confiance", "MITRE"],
                          [[i.type, i.valeur, i.menace, f"{i.confiance} %", i.technique_mitre] for i in iocs.values()],
                          [W * 0.10, W * 0.30, W * 0.34, W * 0.13, W * 0.13], st))
    e.append(Paragraph("Journal des actions", st["h2"]))
    e.append(_tableau(["Date", "Utilisateur", "Action", "Détail"],
                      [[f"{h.horodatage:%d/%m %H:%M}", h.utilisateur.username if h.utilisateur else "—",
                        libelle_action(h.action), h.details] for h in historique],
                      [W * 0.15, W * 0.15, W * 0.25, W * 0.45], st))
    return _construire(e, f"Rapport incident {inc.reference}")
