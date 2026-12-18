// Thème : sombre par défaut, choix mémorisé. Chargé avant le rendu pour éviter l'éclair.
(function () {
  var t = null;
  try { t = localStorage.getItem("argonis-theme"); } catch (e) {}
  var r = document.documentElement;
  r.setAttribute("data-theme", t === "light" ? "light" : "dark");
  // Mode sobre : imposé par le serveur (data-sober-forced), ou choisi pour ce navigateur.
  var s = null;
  try { s = localStorage.getItem("argonis-sober"); } catch (e) {}
  if (s === "1") r.setAttribute("data-sober", "1");
})();
