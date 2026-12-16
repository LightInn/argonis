(function () {
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    // Le dashboard est souvent servi en HTTP simple : l'API moderne n'y existe pas.
    return new Promise(function (ok, ko) {
      var ta = document.createElement("textarea");
      ta.value = text; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      try { document.execCommand("copy") ? ok() : ko(); } catch (e) { ko(e); } finally { ta.remove(); }
    });
  }
  document.addEventListener("click", function (e) {
    var t = e.target.closest ? e.target.closest("[data-copy]") : null;
    if (t) {
      var src = document.querySelector(t.getAttribute("data-copy"));
      if (!src) return;
      var old = t.textContent;
      copyText(src.value || src.textContent).then(function () { t.textContent = "Copié ✓"; },
        function () { src.focus(); src.select(); t.textContent = "Ctrl+C pour copier"; });
      setTimeout(function () { t.textContent = old; }, 2000);
      return;
    }
    if (e.target.id === "theme-toggle") {
      var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("argonis-theme", next); } catch (err) {}
      document.dispatchEvent(new Event("argonis:theme"));
    }
    if (e.target.matches && e.target.matches("[data-select-all]")) e.target.select();
  });
})();
