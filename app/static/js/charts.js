// Graphiques SVG sans bibliothèque : colonnes (simples ou empilées) et carte de chaleur.
(() => {
  "use strict";
  const NS = "http://www.w3.org/2000/svg", { $$, el } = window.SOC;
  const svg = (t, a = {}, ...e) => { const n = document.createElementNS(NS, t); for (const k in a) n.setAttribute(k, a[k]); n.append(...e); return n; };
  const nb = (n) => n.toLocaleString("fr-FR");
  const bulle = document.body.appendChild(el("div", { id: "infobulle" }));
  bulle.setAttribute("role", "status");
  function montrer(e, titre, lignes) {
    bulle.replaceChildren(el("b", {}, titre), ...lignes.map(([c, n, v]) => { const d = el("div"); if (c) d.append(el("i", { className: `carre ${c}` })); d.append(n, el("em", {}, v)); return d; }));
    bulle.classList.add("vue");
    const r = bulle.getBoundingClientRect(), x = e.clientX + 14, y = e.clientY - r.height - 10;
    bulle.style.left = `${x + r.width > innerWidth - 8 ? e.clientX - r.width - 14 : x}px`; bulle.style.top = `${Math.max(8, y)}px`;
  }
  const cacher = () => bulle.classList.remove("vue");
  function echelle(maxi) {
    const brut = Math.max(maxi, 1) / 4, p = 10 ** Math.floor(Math.log10(brut)), pas = Math.max(1, [1, 2, 5, 10].map((k) => k * p).find((k) => k >= brut));
    return { pas, haut: Math.ceil(Math.max(maxi, 1) / pas) * pas };
  }
  const couleur = (s) => `c-${s.cle || "accent"}`;

  function colonnes(boite, d, anime) {
    const W = boite.clientWidth, H = +boite.dataset.h || 230, g = 34, b = 24, h = 8, n = d.labels.length;
    const totaux = d.labels.map((_, i) => d.series.reduce((s, x) => s + x.valeurs[i], 0)), { pas, haut } = echelle(Math.max(...totaux));
    const y = (v) => h + (H - h - b) * (1 - v / haut), large = (W - g) / n, barre = Math.min(24, Math.max(3, large * .68));
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": boite.dataset.titre || "Graphique" });
    for (let v = 0; v <= haut; v += pas) s.append(svg("line", { class: "axe", x1: g, x2: W, y1: y(v), y2: y(v) }), Object.assign(svg("text", { x: g - 8, y: y(v) + 4, "text-anchor": "end" }), { textContent: nb(v) }));
    const saut = Math.ceil(n / Math.max(2, Math.floor((W - g) / 58)));
    d.labels.forEach((l, i) => {
      const cx = g + large * (i + .5), bande = svg("g", { class: "bande" }), pile = svg("g", anime ? { class: "pousse", style: `animation-delay:${i * 18}ms` } : {});
      let bas = 0;
      const presentes = [...d.series].reverse().filter((x) => x.valeurs[i]);
      presentes.forEach((x, k) => {
        const y1 = y(bas + x.valeurs[i]), y0 = y(bas) - (k ? 2 : 0), ht = Math.max(1, y0 - y1), r = k === presentes.length - 1 ? Math.min(4, ht, barre / 2) : 0, x0 = cx - barre / 2;
        pile.append(svg("path", { class: couleur(x), d: `M${x0} ${y0}V${y1 + r}q0 ${-r} ${r} ${-r}h${barre - 2 * r}q${r} 0 ${r} ${r}V${y0}z` }));
        bas += x.valeurs[i];
      });
      bande.append(svg("rect", { class: "viseur", x: g + large * i, y: h, width: large, height: H - h - b }), pile);
      if (i % saut === 0) bande.append(Object.assign(svg("text", { x: cx, y: H - 5, "text-anchor": "middle" }), { textContent: l }));
      bande.addEventListener("pointermove", (e) => montrer(e, l, [...d.series].reverse().map((x) => [couleur(x), x.nom, nb(x.valeurs[i])]).concat(d.series.length > 1 ? [["", "Total", nb(totaux[i])]] : [])));
      bande.addEventListener("pointerleave", cacher);
      s.append(bande);
    });
    boite.replaceChildren(s);
  }

  function chaleur(boite, d, anime) {
    const W = boite.clientWidth, g = 44, b = 20, c = d.colonnes.length, l = d.lignes.length, cw = (W - g) / c, ch = 22, H = l * ch + b, maxi = Math.max(1, ...d.valeurs.flat());
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, height: H, role: "img", "aria-label": boite.dataset.titre || "Carte de chaleur" });
    d.lignes.forEach((nom, i) => {
      s.append(Object.assign(svg("text", { x: 0, y: i * ch + 15 }), { textContent: nom }));
      d.valeurs[i].forEach((v, j) => {
        const r = svg("rect", { x: g + j * cw + 1, y: i * ch + 1, width: Math.max(1, cw - 2), height: ch - 2, rx: 3, class: "c-accent", style: v ? `opacity:${.2 + .8 * Math.sqrt(v / maxi)}` : "fill:var(--releve)" });
        r.addEventListener("pointermove", (e) => montrer(e, `${nom}, ${d.colonnes[j]}`, [["", d.unite, nb(v)]])); r.addEventListener("pointerleave", cacher);
        s.append(r);
      });
    });
    const saut = Math.ceil(c / Math.max(2, Math.floor((W - g) / 46)));
    d.colonnes.forEach((nom, j) => { if (j % saut === 0) s.append(Object.assign(svg("text", { x: g + j * cw + 1, y: H - 3 }), { textContent: nom })); });
    boite.replaceChildren(s);
    if (anime) s.animate?.([{ clipPath: "inset(0 100% 0 0)" }, { clipPath: "inset(0 0 0 0)" }], { duration: 600, easing: "cubic-bezier(.2,.7,.2,1)" });
  }

  function etincelle(boite, v) {
    const W = 120, H = 30, m = Math.max(1, ...v), p = v.map((x, i) => `${(i * W / (v.length - 1)).toFixed(1)} ${(H - 3 - (H - 6) * x / m).toFixed(1)}`);
    boite.replaceChildren(svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", height: H, "aria-hidden": "true" }, svg("path", { d: `M0 ${H}L${p.join("L")}L${W} ${H}z`, class: "c-accent", style: "opacity:.12" }), svg("path", { d: `M${p.join("L")}`, style: "fill:none;stroke:var(--accent);stroke-width:2", "vector-effect": "non-scaling-stroke" })));
  }

  const types = { colonnes, chaleur, etincelle }, calme = matchMedia("(prefers-reduced-motion: reduce)").matches;
  $$("[data-graphe]").forEach((boite) => {
    const d = JSON.parse(document.getElementById(boite.dataset.source).textContent);
    let largeur = 0;
    new ResizeObserver(() => { const w = boite.clientWidth; if (w && w !== largeur) { types[boite.dataset.graphe](boite, d, !largeur && !calme); largeur = w; } }).observe(boite);
  });
})();
