// Chargé avant l'affichage : évite l'éclair de thème.
(() => {
  let t = null;
  try { t = localStorage.getItem("theme"); } catch { /* stockage bloqué */ }
  document.documentElement.dataset.theme = t === "clair" ? "clair" : "sombre";
  document.documentElement.classList.add("js");
  // Ouverture animée, une seule fois après la connexion
  try { if (sessionStorage.getItem("arrivee")) { sessionStorage.removeItem("arrivee"); document.documentElement.classList.add("arrivee"); } } catch { /* stockage bloqué */ }
})();
