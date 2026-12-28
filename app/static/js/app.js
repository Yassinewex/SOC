// Comportements communs de l'interface. Tout fonctionne par attributs data-* (aucun script dans les pages : CSP stricte).
(() => {
  "use strict";
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const racine = document.documentElement;
  const garder = (k, v) => { try { localStorage.setItem(k, v); } catch { /* stockage bloqué */ } };
  const lire = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
  const base = $("link[data-icones]")?.href || "";
  const ico = (n, c = "") => { const s = document.createElementNS("http://www.w3.org/2000/svg", "svg"); s.setAttribute("class", "ico " + c); s.setAttribute("aria-hidden", "true"); const u = document.createElementNS("http://www.w3.org/2000/svg", "use"); u.setAttribute("href", `${base}#${n}`); s.append(u); return s; };
  const el = (t, props = {}, ...enfants) => { const e = Object.assign(document.createElement(t), props); e.append(...enfants); return e; };
  window.SOC = { $, $$, el, ico };

  // ---------------------------------------------------------------- messages
  const zone = $(".bulles");
  function bulle(texte, niveau = "info", lien) {
    if (!zone) return;
    const icone = { success: "ok", warning: "alerte", danger: "alerte", info: "info" }[niveau] || "info";
    const p = el("p", {}, texte);
    if (lien) p.append(" ", el("a", { href: lien.href, textContent: lien.texte }));
    const b = el("div", { className: `bulle ${niveau}` }, ico(icone), p, el("button", { type: "button", ariaLabel: "Fermer" }, ico("fermer", "s")));
    zone.append(b);
    installer(b, niveau);
  }
  function installer(b, niveau) {
    const fermer = () => { b.classList.add("part"); setTimeout(() => b.remove(), 220); };
    $("button", b).addEventListener("click", fermer);
    if (niveau !== "danger") { let t = setTimeout(fermer, 6500); b.addEventListener("mouseenter", () => clearTimeout(t)); b.addEventListener("mouseleave", () => { t = setTimeout(fermer, 2500); }); }
  }
  $$(".bulle").forEach((b) => installer(b, b.classList.contains("danger") ? "danger" : ""));
  window.SOC.bulle = bulle;

  // ---------------------------------------------------------------- thème, menu mobile, menus déroulants
  $("[data-theme-bascule]")?.addEventListener("click", () => {
    const t = racine.dataset.theme === "clair" ? "sombre" : "clair";
    racine.dataset.theme = t; garder("theme", t);
  });
  const menuBtn = $(".menu-btn");
  const menu = (ouvert) => { document.body.classList.toggle("menu-ouvert", ouvert); menuBtn?.setAttribute("aria-expanded", ouvert); };
  menuBtn?.addEventListener("click", () => menu(!document.body.classList.contains("menu-ouvert")));
  $(".voile-m")?.addEventListener("click", () => menu(false));
  document.addEventListener("click", (e) => $$("details.deroule[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; }));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { menu(false); $$("details.deroule[open]").forEach((d) => { d.open = false; $("summary", d).focus(); }); } });
  $(".menu [aria-current]")?.scrollIntoView({ block: "nearest" });

  // ---------------------------------------------------------------- heures : UTC (référence du SOC) ou locale
  const deux = (n) => String(n).padStart(2, "0");
  let local = lire("heure") === "locale";
  function ecrire(d, forme) {
    const g = (m) => d[(local ? "get" : "getUTC") + m]();
    const jour = `${deux(g("Date"))}/${deux(g("Month") + 1)}`, heure = `${deux(g("Hours"))}:${deux(g("Minutes"))}`;
    return { court: `${jour} ${heure}`, jour: `${jour}/${g("FullYear")}`, sec: `${jour}/${g("FullYear")} ${heure}:${deux(g("Seconds"))}` }[forme] || `${jour}/${g("FullYear")} ${heure}`;
  }
  const horloge = $(".horloge");
  function tic() { if (!horloge) return; const d = new Date(); $("time", horloge).textContent = ecrire(d, "sec").slice(11) + (local ? " locale" : " UTC"); }
  function heures(r = document) {
    $$("time[data-forme]", r).forEach((t) => { const d = new Date(t.dateTime); if (!isNaN(d)) { t.textContent = ecrire(d, t.dataset.forme); t.title = local ? "Heure locale" : "UTC"; } });
  }
  horloge?.addEventListener("click", () => { local = !local; garder("heure", local ? "locale" : "utc"); heures(); tic(); });
  heures(); tic(); setInterval(tic, 1000);

  // ---------------------------------------------------------------- dialogues et confirmations
  document.addEventListener("click", (e) => {
    const o = e.target.closest("[data-ouvre]");
    if (o) { e.preventDefault(); const d = document.getElementById(o.dataset.ouvre); d.showModal(); $("input:not([type=hidden]), select, textarea", d)?.focus(); }
    if (e.target.closest("[data-ferme]")) e.target.closest("dialog").close();
    if (e.target.matches?.("dialog")) { const r = e.target.getBoundingClientRect(); if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) e.target.close(); }
    if (e.target.closest("[data-imprimer]")) window.print();
    const c = e.target.closest("[data-copier]");
    if (c) navigator.clipboard?.writeText(c.dataset.copier).then(() => bulle("Copié dans le presse-papiers.", "success"), () => bulle("Copie impossible : sélectionnez le texte.", "warning"));
  });
  const conf = $("#confirmation");
  document.addEventListener("submit", (e) => {
    const f = e.target, b = e.submitter, question = b?.dataset.confirme || f.dataset.confirme;
    if (f.method === "dialog") return;
    if (question && !f.dataset.sur) {
      e.preventDefault();
      $("p", conf).textContent = question;
      conf.showModal();
      conf.onclose = () => { if (conf.returnValue === "oui") { f.dataset.sur = "1"; f.requestSubmit(b); } conf.returnValue = ""; };
      return;
    }
    if (f.method === "post") {
      if (f.dataset.envoi) { e.preventDefault(); return; }  // double clic
      f.dataset.envoi = "1"; b?.classList.add("charge");
    }
  });
  window.addEventListener("pageshow", () => $$("form[data-envoi]").forEach((f) => { delete f.dataset.envoi; delete f.dataset.sur; $$(".charge", f).forEach((b) => b.classList.remove("charge")); }));

  // ---------------------------------------------------------------- filtres envoyés au changement, dépôt de fichiers, onglets
  $$("form[data-auto]").forEach((f) => {
    f.addEventListener("change", (e) => { if (e.target.type !== "search" && e.target.type !== "text") f.requestSubmit(); });
    f.addEventListener("submit", () => $$("input, select", f).forEach((c) => { if (!c.value) c.disabled = true; }));
  });
  window.addEventListener("pageshow", () => $$("form[data-auto] :disabled").forEach((c) => { c.disabled = false; }));
  $$(".depot").forEach((d) => {
    const i = $("input", d), t = $("[data-nom]", d), vide = t.textContent;
    i.addEventListener("change", () => { t.textContent = i.files[0] ? `${i.files[0].name} — ${(i.files[0].size / 1024).toFixed(0)} Ko` : vide; });
    ["dragenter", "dragover"].forEach((n) => d.addEventListener(n, () => d.classList.add("dessus")));
    ["dragleave", "drop"].forEach((n) => d.addEventListener(n, () => d.classList.remove("dessus")));
  });
  $$("[role=tablist]").forEach((liste) => {
    const onglets = $$("[role=tab]", liste);
    const montrer = (o, memoriser) => {
      onglets.forEach((x) => { const on = x === o; x.setAttribute("aria-selected", on); x.tabIndex = on ? 0 : -1; document.getElementById(x.getAttribute("aria-controls")).hidden = !on; });
      if (memoriser) history.replaceState(null, "", "#" + o.getAttribute("aria-controls"));
      window.dispatchEvent(new Event("resize"));
    };
    onglets.forEach((o, i) => {
      o.addEventListener("click", () => montrer(o, true));
      o.addEventListener("keydown", (e) => { const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (d) { const s = onglets[(i + d + onglets.length) % onglets.length]; s.focus(); montrer(s, true); } });
    });
    const depuisUrl = () => onglets.find((o) => "#" + o.getAttribute("aria-controls") === location.hash);
    montrer(depuisUrl() || onglets[0]);
    window.addEventListener("hashchange", () => { const o = depuisUrl(); if (o) montrer(o); });
  });

  // ---------------------------------------------------------------- sélection multiple
  $$("form[data-selection]").forEach((f) => {
    const cases = $$("tbody input[type=checkbox]", f), tout = $("thead input[type=checkbox]", f), barre = $(".groupee", f);
    let dernier = null;
    const maj = () => {
      const n = cases.filter((c) => c.checked).length;
      barre.classList.toggle("active", n > 0);
      $("[data-nb]", barre).textContent = `${n} sélectionnée${n > 1 ? "s" : ""}`;
      tout.checked = n === cases.length && n > 0; tout.indeterminate = n > 0 && n < cases.length;
      cases.forEach((c) => c.closest("tr").classList.toggle("choisi", c.checked));
    };
    cases.forEach((c, i) => c.addEventListener("click", (e) => { if (e.shiftKey && dernier !== null) cases.slice(Math.min(i, dernier), Math.max(i, dernier) + 1).forEach((x) => { x.checked = c.checked; }); dernier = i; maj(); }));
    tout?.addEventListener("change", () => { cases.forEach((c) => { c.checked = tout.checked; }); maj(); });
    if (cases.length) maj();
  });

  // ---------------------------------------------------------------- compteurs animés
  if (!matchMedia("(prefers-reduced-motion: reduce)").matches) $$("[data-compteur]").forEach((n) => {
    const fin = +n.dataset.compteur, debut = performance.now(), texte = n.textContent;
    if (!(fin > 4)) return;
    const pas = (t) => { const p = Math.min(1, (t - debut) / 650); n.textContent = p < 1 ? Math.round(fin * (1 - (1 - p) ** 3)).toLocaleString("fr-FR") : texte; if (p < 1) requestAnimationFrame(pas); };
    requestAnimationFrame(pas);
  });

  // ---------------------------------------------------------------- triage au clavier : J / K pour circuler, P pour prendre
  const fiches = $$(".fiche-a");
  let rang = -1;
  document.addEventListener("keydown", (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || e.target.matches("input, select, textarea") || $("dialog[open]")) return;
    if (e.key === "/" && $("input[type=search]")) { e.preventDefault(); $("input[type=search]").focus(); }
    if (!fiches.length) return;
    if (e.key === "j" || e.key === "k") { fiches[rang]?.classList.remove("focus"); rang = Math.max(0, Math.min(fiches.length - 1, rang + (e.key === "j" ? 1 : -1))); fiches[rang].classList.add("focus"); fiches[rang].scrollIntoView({ block: "center", behavior: "smooth" }); }
    if (e.key === "p" && fiches[rang]) $("button[value=prendre]", fiches[rang])?.click();
    if (e.key === "Enter" && fiches[rang] && document.activeElement === document.body) $("h3 a", fiches[rang])?.click();
  });

  // ---------------------------------------------------------------- palette de commandes (Ctrl+K)
  const pal = $("#palette");
  if (pal) {
    const champ = $("input", pal), res = $(".res", pal);
    const pages = $$(".menu a").map((a) => ({ titre: $("span", a).textContent, detail: "Page", lien: a.href }));
    let i = 0, minuterie, demande = 0;
    const liens = () => $$("a", res);
    const viser = (n) => { const l = liens(); l[i]?.classList.remove("actif"); i = Math.max(0, Math.min(l.length - 1, n)); l[i]?.classList.add("actif"); l[i]?.scrollIntoView({ block: "nearest" }); };
    const rendre = (groupes) => {
      res.replaceChildren(...groupes.flatMap((g) => [el("h3", {}, g.nom), ...g.resultats.map((r) => el("a", { href: r.lien }, el("span", {}, r.titre), el("small", {}, r.detail || "")))]));
      if (!groupes.length) res.append(el("p", { className: "vide" }, "Aucun résultat."));
      i = 0; viser(0);
    };
    const normal = (s) => s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
    const chercher = () => {
      const q = champ.value.trim(), p = pages.filter((x) => normal(x.titre).includes(normal(q)));
      const locaux = p.length ? [{ nom: "Pages", resultats: p }] : [];
      if (q.length < 2) return rendre(locaux);
      clearTimeout(minuterie); const n = ++demande;
      minuterie = setTimeout(async () => {
        try { const r = await fetch(`/api/recherche?q=${encodeURIComponent(q)}`); const j = await r.json(); if (n === demande) rendre([...(j.groupes || []), ...locaux]); }
        catch { if (n === demande) rendre(locaux); }
      }, 160);
    };
    const ouvrir = () => { if (pal.open) return; champ.value = ""; rendre([{ nom: "Pages", resultats: pages }]); pal.showModal(); champ.focus(); };
    $(".chercher")?.addEventListener("click", ouvrir);
    champ.addEventListener("input", chercher);
    pal.addEventListener("keydown", (e) => { if (e.key === "ArrowDown") { e.preventDefault(); viser(i + 1); } if (e.key === "ArrowUp") { e.preventDefault(); viser(i - 1); } if (e.key === "Enter") { e.preventDefault(); liens()[i]?.click(); } });
    document.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); ouvrir(); } });
  }

  // ---------------------------------------------------------------- état en direct : compteurs, notifications, nouvelles alertes
  const pouls = $(".pouls");
  if (document.body.dataset.direct !== undefined) {
    let derniere = null;
    const compte = (sel, n) => $$(sel).forEach((c) => { c.textContent = n > 99 ? "99+" : n; c.hidden = !n; });
    const interroger = async () => {
      if (document.hidden) return;
      try {
        const r = await fetch("/api/direct", { headers: { Accept: "application/json" } });
        if (r.status === 401) { location.reload(); return; }
        if (!r.ok) throw new Error(r.status);
        const j = await r.json();
        compte("[data-c=nouvelles]", j.nouvelles); compte("[data-c=notes]", j.non_lues);
        const liste = $("[data-notes]");
        if (liste) liste.replaceChildren(...(j.notifications.length ? j.notifications.map((n) => el("a", { href: `/notifications/${n.id}`, className: "note-l" }, el("i", { className: `puce ${n.niveau}` }), el("span", {}, n.titre, el("small", {}, ecrire(new Date(n.date), "court"))))) : [el("p", { className: "vide" }, "Aucune notification non lue.")]));
        if (derniere !== null && j.derniere_alerte > derniere) bulle(`${j.nouvelles} alerte(s) à trier.`, "warning", { href: "/alertes/?statut=nouvelle", texte: "Voir" });
        derniere = j.derniere_alerte;
        pouls?.classList.remove("coupe"); if (pouls) pouls.parentElement.title = "Connecté au serveur. Cliquer : UTC / heure locale";
      } catch { pouls?.classList.add("coupe"); if (pouls) pouls.parentElement.title = "Serveur injoignable"; }
    };
    interroger(); setInterval(interroger, 20000);
    document.addEventListener("visibilitychange", interroger);
  }
})();
