// Graphe d'investigation : entités d'un incident et relations. Disposition par forces, nœuds déplaçables.
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg", { $, el } = window.SOC, boite = $("[data-toile]");
  if (!boite) return;
  const icones = $("link[data-icones]").href, ICO = { incident: "incident", ip: "globe", machine: "machine", compte: "profil", technique: "mitre", ioc: "ioc" };
  const svg = (t, a = {}, ...e) => { const n = document.createElementNS(NS, t); for (const k in a) n.setAttribute(k, a[k]); n.append(...e); return n; };
  let noeuds, liens, dessin, W, H, chauffe = 0, tire = null, pret = false;

  function forces(k) {
    for (const a of noeuds) {
      for (const b of noeuds) { if (a === b) continue; const dx = a.x - b.x || .1, dy = a.y - b.y || .1, d2 = Math.max(120, dx * dx + dy * dy), f = 15000 / d2 * k, d = Math.sqrt(d2); a.vx += dx / d * f; a.vy += dy / d * f; }
      a.vx += (W / 2 - a.x) * .012 * k; a.vy += (H / 2 - a.y) * .022 * k;
    }
    for (const l of liens) { const dx = l.b.x - l.a.x, dy = l.b.y - l.a.y, d = Math.hypot(dx, dy) || 1, f = (d - 160) * .045 * k; l.a.vx += dx / d * f; l.a.vy += dy / d * f; l.b.vx -= dx / d * f; l.b.vy -= dy / d * f; }
    for (const n of noeuds) { if (n !== tire) { n.x += n.vx *= .82; n.y += n.vy *= .82; } n.x = Math.max(60, Math.min(W - 60, n.x)); n.y = Math.max(28, Math.min(H - 42, n.y)); }
  }
  function placer() {
    for (const l of liens) { const { a, b } = l; l.trait.setAttribute("x1", a.x); l.trait.setAttribute("y1", a.y); l.trait.setAttribute("x2", b.x); l.trait.setAttribute("y2", b.y); l.texte.setAttribute("x", (a.x + b.x) / 2); l.texte.setAttribute("y", (a.y + b.y) / 2 - 4); }
    for (const n of noeuds) n.g.setAttribute("transform", `translate(${n.x.toFixed(1)} ${n.y.toFixed(1)})`);
  }
  function boucle() { if (chauffe < .02) { chauffe = 0; return; } forces(chauffe); chauffe *= .97; placer(); requestAnimationFrame(boucle); }
  const relancer = (k) => { const arret = !chauffe; chauffe = Math.max(chauffe, k); if (arret) requestAnimationFrame(boucle); };
  function surligner(n) {
    const v = n && new Set([n, ...liens.filter((l) => l.a === n || l.b === n).flatMap((l) => [l.a, l.b])]);
    noeuds.forEach((x) => x.g.classList.toggle("pale", !!v && !v.has(x)));
    liens.forEach((l) => { const p = !!v && l.a !== n && l.b !== n; l.trait.classList.toggle("pale", p); l.texte.classList.toggle("vu", !!v && !p); });
  }

  async function charger() {
    if (pret || !boite.clientWidth) return;
    pret = true;
    const r = await fetch(boite.dataset.toile), j = await r.json();
    if (j.noeuds.length < 2) { boite.replaceChildren(el("p", { className: "vide" }, "Associez des alertes ou des IOC à l'incident pour construire le graphe.")); return; }
    W = boite.clientWidth; H = boite.clientHeight;
    const id = {};
    noeuds = j.noeuds.map((n, i) => { const t = i / j.noeuds.length * Math.PI * 2; return id[n.id] = { ...n, x: W / 2 + (i ? Math.cos(t) * W * .3 : 0), y: H / 2 + (i ? Math.sin(t) * H * .34 : 0), vx: 0, vy: 0 }; });
    liens = j.liens.map((l) => ({ a: id[l.de], b: id[l.vers], nom: l.nom, trait: svg("line"), texte: Object.assign(svg("text", { class: "etq" }), { textContent: l.nom }) }));
    dessin = svg("svg", { viewBox: `0 0 ${W} ${H}`, class: "toile", role: "group", "aria-label": "Graphe des entités de l'incident" });
    dessin.append(...liens.map((l) => l.trait), ...liens.map((l) => l.texte));
    for (const n of noeuds) {
      const R = n.genre === "incident" ? 23 : 18;
      n.g = svg("g", { class: `noeud n-${n.genre}${n.ioc || n.genre === "ioc" ? " menace" : ""}`, tabindex: 0, role: n.lien ? "link" : "img", "aria-label": `${n.genre} ${n.libelle}` }, svg("circle", { r: R }), svg("use", { href: `${icones}#${ICO[n.genre] || "info"}`, x: -10, y: -10, width: 20, height: 20 }), Object.assign(svg("text", { y: R + 15 }), { textContent: n.libelle }), Object.assign(svg("title"), { textContent: n.lien ? `${n.libelle} (cliquer pour ouvrir)` : n.libelle }));
      let bouge = 0;
      n.g.addEventListener("pointerdown", (e) => { tire = n; bouge = 0; n.g.setPointerCapture(e.pointerId); });
      n.g.addEventListener("pointermove", (e) => { if (tire !== n) return; const b = dessin.getBoundingClientRect(); bouge += Math.abs(e.movementX) + Math.abs(e.movementY); n.x = e.clientX - b.left; n.y = e.clientY - b.top; n.vx = n.vy = 0; relancer(.35); });
      n.g.addEventListener("pointerup", () => { tire = null; if (bouge < 5 && n.lien) location.href = n.lien; });
      n.g.addEventListener("keydown", (e) => { if (e.key === "Enter" && n.lien) location.href = n.lien; });
      n.g.addEventListener("pointerenter", () => surligner(n)); n.g.addEventListener("pointerleave", () => surligner(null));
      n.g.addEventListener("focus", () => surligner(n)); n.g.addEventListener("blur", () => surligner(null));
      dessin.append(n.g);
    }
    for (let i = 0; i < 260; i++) forces(1 - i / 280);
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) placer();
    else { for (const n of noeuds) { n.x += (W / 2 - n.x) * .35; n.y += (H / 2 - n.y) * .35; } placer(); relancer(.6); }
    boite.replaceChildren(dessin);
  }
  new ResizeObserver(charger).observe(boite);
})();
