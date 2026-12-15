// Thème : sombre par défaut, choix mémorisé. Chargé avant le rendu pour éviter l'éclair.
(function () {
  var t = null;
  try { t = localStorage.getItem("argonis-theme"); } catch (e) {}
  document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
})();
