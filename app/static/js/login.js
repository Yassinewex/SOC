// Page de connexion : globe surveillé en rotation. Les paquets circulent, les attaques (orange) sont arrêtées à l'arrivée.
(() => {
  "use strict";
  const c = document.querySelector("canvas"), x = c.getContext("2d"), calme = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const N = 950, OR = Math.PI * (3 - Math.sqrt(5)), pts = [], etoiles = [], arcs = [];
  for (let i = 0; i < N; i++) { const y = 1 - 2 * (i + .5) / N, r = Math.sqrt(1 - y * y), a = i * OR; pts.push([Math.cos(a) * r, y, Math.sin(a) * r]); }
  for (let i = 0; i < 90; i++) etoiles.push([Math.random(), Math.random(), Math.random() * 1.1 + .3, Math.random() * 6]);
  let W, H, R, CX, CY, prochain = 0, sx = 0, sy = 0, vx = 0, vy = 0;
  function taille() {
    const d = Math.min(2, devicePixelRatio || 1); W = c.clientWidth; H = c.clientHeight; c.width = W * d; c.height = H * d; x.setTransform(d, 0, 0, d, 0, 0);
    R = Math.min(W * .46, H * .43); CX = W * .63; CY = H * .5;
  }
  const melange = (a, b, k) => { const m = [0, 1, 2].map((i) => a[i] * (1 - k) + b[i] * k), l = Math.hypot(...m) || 1; return m.map((v) => v / l); };
  function image(t) {
    sx += (vx - sx) * .05; sy += (vy - sy) * .05;
    const ry = t * .00016 + sx * .5, rx = -.32 + sy * .3, cy = Math.cos(ry), ny = Math.sin(ry), cx = Math.cos(rx), nx = Math.sin(rx);
    const proj = ([a, b, d], k = 1) => { const X = a * cy + d * ny, Z = -a * ny + d * cy, Y = b * cx - Z * nx, z = b * nx + Z * cx, p = 1 / (1 - z * .22); return [CX + X * R * k * p * .9, CY + Y * R * k * p * .9, z]; };
    x.clearRect(0, 0, W, H);
    for (const [a, b, r, f] of etoiles) { x.fillStyle = `rgba(150,185,230,${.18 + .16 * Math.sin(t / 900 + f)})`; x.fillRect(a * W, b * H, r, r); }
    let g = x.createRadialGradient(CX, CY, R * .55, CX, CY, R * 1.35); g.addColorStop(0, "rgba(38,120,220,.20)"); g.addColorStop(.62, "rgba(38,120,220,.10)"); g.addColorStop(1, "rgba(38,120,220,0)");
    x.fillStyle = g; x.beginPath(); x.arc(CX, CY, R * 1.35, 0, 7); x.fill();
    const balayage = Math.sin(t / 2100);                                        // bande de scan qui monte et descend
    for (const p of pts) { const [a, b, z] = proj(p), s = Math.max(0, 1 - Math.abs(p[1] - balayage) * 7), o = (z + 1) / 2; x.fillStyle = s > 0 ? `rgba(${120 + 100 * s | 0},${190 + 40 * s | 0},255,${.12 + o * .55 + s * .3})` : `rgba(105,168,245,${.08 + o * .72})`; x.beginPath(); x.arc(a, b, .8 + o * 1.5 + s * .9, 0, 7); x.fill(); }
    if (t > prochain) { prochain = t + 430; const a = pts[Math.random() * N | 0]; let b, n = 0; do b = pts[Math.random() * N | 0]; while (++n < 30 && Math.abs(a[0] * b[0] + a[1] * b[1] + a[2] * b[2] - .35) > .4); arcs.push({ a, b, t, mal: Math.random() < .3 }); }
    for (let i = arcs.length - 1; i >= 0; i--) {
      const q = arcs[i], k = (t - q.t) / 1700; if (k > 1.55) { arcs.splice(i, 1); continue; }
      const rgb = q.mal ? "240,120,64" : "110,185,255", tete = Math.min(1, k), queue = Math.max(0, k - .45);
      x.lineWidth = q.mal ? 1.8 : 1.3;
      for (let s = 0; s < 26; s++) { const u = queue + (tete - queue) * s / 26, v = queue + (tete - queue) * (s + 1) / 26; if (u >= 1 || tete <= queue) break; const A = proj(melange(q.a, q.b, u), 1 + .34 * Math.sin(Math.PI * u)), B = proj(melange(q.a, q.b, v), 1 + .34 * Math.sin(Math.PI * v)); x.strokeStyle = `rgba(${rgb},${(s / 26) * (A[2] > -.25 ? .95 : .18)})`; x.beginPath(); x.moveTo(A[0], A[1]); x.lineTo(B[0], B[1]); x.stroke(); }
      if (k >= 1) { const e = (k - 1) / .55, B = proj(q.b); if (B[2] > -.2) { x.strokeStyle = `rgba(${q.mal ? "90,225,160" : rgb},${1 - e})`; x.lineWidth = 2; x.beginPath(); if (q.mal) for (let h = 0; h < 7; h++) x.lineTo(B[0] + Math.cos(h * Math.PI / 3 + .52) * (5 + 17 * e), B[1] + Math.sin(h * Math.PI / 3 + .52) * (5 + 17 * e)); else x.arc(B[0], B[1], 3 + 13 * e, 0, 7); x.stroke(); } }
    }
    if (!calme) requestAnimationFrame(image);
  }
  taille(); addEventListener("resize", () => { taille(); if (calme) image(9000); });
  addEventListener("pointermove", (e) => { vx = e.clientX / innerWidth - .5; vy = e.clientY / innerHeight - .5; });
  requestAnimationFrame(image);
  // L'ouverture animée ne joue qu'après une connexion (voir theme.js)
  document.querySelector("form")?.addEventListener("submit", () => { try { sessionStorage.setItem("arrivee", "1"); } catch { /* stockage bloqué */ } });
})();
