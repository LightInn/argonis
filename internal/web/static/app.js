// Le comportement du dashboard : horloge, pré (ce qu'il dit vient de /scene),
// palette ⌘K, tiroir des alertes, aimant des cartes, copie, thème. Pas de script en ligne (CSP).
(function () {
  "use strict";
  var doc = document, root = doc.documentElement;
  function $(s, r) { return (r || doc).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || doc).querySelectorAll(s)); }
  function still() { return window.Atlas ? window.Atlas.still() : false; }
  function store(k, v) { try { if (v === undefined) return localStorage.getItem(k); localStorage.setItem(k, v); } catch (e) { return null; } }

  // ---------------------------------------------------------------- copie
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    // Le dashboard est souvent servi en HTTP simple : l'API moderne n'y existe pas.
    return new Promise(function (ok, ko) {
      var ta = doc.createElement("textarea");
      ta.value = text; ta.setAttribute("readonly", ""); ta.className = "sr-only";
      doc.body.appendChild(ta); ta.select();
      try { doc.execCommand("copy") ? ok() : ko(); } catch (e) { ko(e); } finally { ta.remove(); }
    });
  }

  // ---------------------------------------------------------------- horloge
  var MONTHS = ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."];
  var DAYS = ["dim.", "lun.", "mar.", "mer.", "jeu.", "ven.", "sam."];
  function clock() {
    var d = new Date(), hh = ("0" + d.getHours()).slice(-2), mm = ("0" + d.getMinutes()).slice(-2);
    $$("[data-clock]").forEach(function (el) {
      el.textContent = el.hasAttribute("data-time-only") ? hh + ":" + mm : DAYS[d.getDay()] + " " + d.getDate() + " " + MONTHS[d.getMonth()] + " · " + hh + ":" + mm;
    });
  }

  // ---------------------------------------------------------------- le pré
  // Le serveur dit l'état ; la scène le traduit, une seule fois par heure tant qu'il ne change
  // pas. Ce que dit le paysage est aussi écrit pour les lecteurs d'écran (#scene-text).
  var sceneState = null, sceneKey = "", sceneHour = -1, alertCount = 0;
  // Le ciel suit l'heure : le pré se redessine à chaque demi-heure (et la météo change par
  // tranches de trois heures, des multiples de la demi-heure).
  function halfHour() { var d = new Date(); return d.getHours() * 2 + (d.getMinutes() >= 30 ? 1 : 0); }
  function drawScene(force) {
    var el = $("#scene");
    if (el && root.getAttribute("data-sober") === "1") { el.textContent = ""; sceneKey = ""; return; }
    if (!el || !window.Atlas || !sceneState || root.getAttribute("data-theme") === "light") return;
    // Le pré occupe tout l'écran, fixe derrière le contenu, qui défile devant. Les crêtes (et
    // leurs lanternes) tiennent dans la marge laissée sous le titre-réponse, là où rien ne les
    // cache ; le pré descend ensuite jusqu'en bas de la fenêtre. Sur le pré en plein écran,
    // les crêtes par défaut.
    var hero = $(".hero"), ridges = null, H = el.clientHeight || window.innerHeight;
    if (hero && !doc.body.classList.contains("pre-page")) {
      var hb = Math.round(hero.getBoundingClientRect().bottom + window.scrollY), band = parseFloat(getComputedStyle(hero).marginBottom) || 120;
      if (hb + band < H) ridges = [[(hb + band * 0.32) / H, (band * 0.11) / H, 0.011], [(hb + band * 0.6) / H, (band * 0.09) / H, 0.017], [(hb + band * 0.86) / H, (band * 0.07) / H, 0.026]];
    }
    var lit = (sceneState.urgent || 0) + (sceneState.breach || 0); // une intrusion grave allume aussi sa lanterne
    var key = JSON.stringify([lit, sceneState.running, sceneState.fog, el.clientWidth, H, ridges ? ridges[0][0] : 0]);
    var h = halfHour();
    if (!force && key === sceneKey && h === sceneHour && el.childElementCount) return;
    var lastFix = sceneState.last_fix || "", seen = store("argonis-lastfix") || "";
    var star = lastFix && seen && lastFix > seen;
    if (lastFix && lastFix !== seen) store("argonis-lastfix", lastFix);
    window.Atlas.scene(el, { urgent: lit, running: sceneState.running, fog: sceneState.fog, star: star, starSeed: lastFix.length, hour: -1, ridges: ridges });
    sceneKey = key; sceneHour = h;
  }
  function sayScene(s) {
    var t = $("#scene-text");
    if (!t) return;
    var parts = [];
    if (s.breach) parts.push(s.breach + (s.breach > 1 ? " signaux d'intrusion graves à regarder" : " signal d'intrusion grave à regarder"));
    parts.push(s.urgent ? s.urgent + (s.urgent > 1 ? " gestes urgents à faire" : " geste urgent à faire") : "aucun geste urgent");
    if (s.running) parts.push("une analyse est en cours");
    (s.silent || []).forEach(function (m) { parts.push("la machine " + m.name + (m.for ? " est muette depuis " + m.for : " n'a encore rien envoyé")); });
    t.textContent = "Paysage : " + parts.join(", ") + ".";
  }
  function fetchScene() {
    if (!$("#scene") || doc.body.getAttribute("data-tab") === "connexion" || folderReader()) return; // pas de session, ou un dossier : rien à dire de la flotte
    fetch("/scene", { headers: { Accept: "application/json" }, credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (s) {
      if (!s) return;
      sceneState = s;
      drawScene(false);
      sayScene(s);
      alertCount = s.alerts || 0;
      $$(".dock [data-alerts] .badge, .dock [data-palette] .badge").forEach(function (b) { b.hidden = !alertCount; });
      $$("[data-intrusions-link]").forEach(function (a) {
        $(".badge", a).hidden = !s.intrusions;
        a.setAttribute("aria-label", s.intrusions ? "Intrusions, " + s.intrusions + " " + (s.intrusions > 1 ? "signaux ouverts" : "signal ouvert") : "Intrusions");
      });
      var btn = $("[data-alerts]");
      if (btn) btn.setAttribute("aria-label", alertCount ? "Alertes, " + alertCount + " en cours" : "Alertes, aucune");
    }).catch(function () {});
  }

  // ---------------------------------------------------------------- palette ⌘K
  var PAGES = [
    { t: "Aperçu", h: "/", k: "g a", i: "overview" },
    { t: "Correctifs : le plan d'action", h: "/correctifs", k: "g c", i: "correctifs" },
    { t: "Historique : ce qui a changé", h: "/historique", k: "g h", i: "historique", fleet: true },
    { t: "Projets et cibles", h: "/projets", k: "g p", i: "projets" },
    { t: "Failles : le registre", h: "/failles", k: "g f", i: "failles" },
    { t: "Veille : pré-annonces et avis sans CVE", h: "/veille", i: "veille", fleet: true },
    { t: "Versions disponibles", h: "/bumps", i: "versions", fleet: true },
    { t: "Intrusions", h: "/intrusions", k: "g i", i: "intrusions", fleet: true },
    { t: "Réglages", h: "/parametres", k: "g r", i: "settings", fleet: true },
    { t: "Le pré, en plein écran", h: "/pre", i: "pre", fleet: true }
  ];
  var index = null, palSel = 0, palItems = [], palOrigin = null;
  function fold(s) { return (s || "").toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, ""); }
  function score(q, text) {
    text = fold(text);
    if (!q) return 1;
    var i = text.indexOf(q);
    if (i === 0) return 3;
    if (i > 0) return 2;
    var p = 0;
    for (var j = 0; j < text.length && p < q.length; j++) if (text[j] === q[p]) p++;
    return p === q.length ? 0.5 : 0;
  }
  function icon(name) {
    var tpl = $("#pal-icons [data-i='" + name + "']");
    return tpl ? tpl.innerHTML : "";
  }
  function palRender() {
    var qRaw = $("#pal-q").value.trim(), q = fold(qRaw), list = $("#pal-list");
    var groups = [];
    var pages = PAGES.filter(function (p) { return !(p.fleet && folderReader()); }).map(function (p) { return { s: score(q, p.t), p: p }; }).filter(function (x) { return x.s > 0; })
      .sort(function (a, b) { return b.s - a.s; }).map(function (x) { return { label: x.p.t, href: x.p.h, hint: x.p.k || "", ic: x.p.i }; });
    var cmds = [
      { label: alertCount ? "Alertes : " + alertCount + " en cours" : "Alertes", run: "alerts", hint: "tiroir", ic: "alerts", top: true },
      { label: "Lancer une analyse maintenant", run: "scan", hint: "collecteur", ic: "scan" },
      { label: root.getAttribute("data-theme") === "light" ? "Passer au thème de nuit" : "Passer au thème clair", run: "theme", hint: "thème", ic: "pre" },
      { label: root.getAttribute("data-still") === "1" ? "Ranimer le paysage" : "Paysage immobile", run: "still", hint: "mouvement", ic: "pre", lively: true },
      { label: store("argonis-saver") === "1" ? "Ne plus ouvrir le pré après 10 min d'inactivité" : "Ouvrir le pré après 10 min d'inactivité", run: "saver", hint: "écran de veille", ic: "pre", lively: true },
      { label: root.getAttribute("data-sober") === "1" ? "Quitter le mode sobre" : "Mode sobre : ni paysage, ni animation, ni graphique décoratif", run: "sober", hint: "ce navigateur", ic: "settings", keep: true }
    ].filter(function (c) {
      if (c.lively && root.getAttribute("data-sober") === "1") return false;
      if (c.run === "sober" && root.hasAttribute("data-sober-forced")) return false;
      return score(q, c.label) > 0 || (c.keep && score(q, "sobre discret simple") > 0);
    });
    if (/^(cve|ghsa|go|pysec|rustsec|osv|debian|dsa|usn|alsa|rhsa)-[\w-]+$/i.test(qRaw)) groups.push({ name: "Faille", items: [{ label: "Ouvrir la fiche " + qRaw.toUpperCase(), href: "/vulns/" + encodeURIComponent(/^ghsa/i.test(qRaw) ? "GHSA" + qRaw.slice(4) : qRaw.toUpperCase()), hint: "fiche", ic: "failles" }] });
    if (pages.length) groups.push({ name: "Pages", items: pages });
    if (index && q) {
      var hits = index.targets.map(function (t) { return { s: Math.max(score(q, t.name), score(q, t.project) * 0.8, score(q, t.image) * 0.7), t: t }; })
        .filter(function (x) { return x.s > 0; }).sort(function (a, b) { return b.s - a.s; }).slice(0, 8)
        .map(function (x) { return { label: x.t.name, href: x.t.href, hint: (x.t.crit ? x.t.crit + " crit. · " : "") + (x.t.project || x.t.node), ic: "projets" }; });
      if (hits.length) groups.push({ name: "Cibles", items: hits });
    }
    if (q) groups.push({ name: "Recherche", items: [{ label: "Chercher « " + qRaw + " » dans les failles", href: "/failles?q=" + encodeURIComponent(qRaw) + "#findings", hint: "failles", ic: "search" }] });
    // Sans recherche, les alertes passent en tête : sur téléphone, le bouton « Plus » du dock
    // est le seul chemin vers elles.
    if (!q && alertCount) { groups.unshift({ name: "Alertes", items: cmds.filter(function (c) { return c.top; }) }); cmds = cmds.filter(function (c) { return !c.top; }); }
    if (cmds.length) groups.push({ name: "Commandes", items: cmds });
    list.innerHTML = "";
    palItems = [];
    groups.forEach(function (g) {
      var h = doc.createElement("li"); h.className = "grp"; h.setAttribute("role", "presentation"); h.textContent = g.name; list.appendChild(h);
      g.items.forEach(function (it) {
        var li = doc.createElement("li"); li.setAttribute("role", "presentation");
        var el = doc.createElement(it.href ? "a" : "button");
        if (it.href) el.href = it.href; else el.type = "button";
        el.setAttribute("role", "option"); el.id = "pal-o" + palItems.length; el.tabIndex = -1;
        el.innerHTML = icon(it.ic);
        var sp = doc.createElement("span"); sp.textContent = it.label; el.appendChild(sp);
        if (it.hint) { var hn = doc.createElement("span"); hn.className = "hint"; hn.textContent = it.hint; el.appendChild(hn); }
        if (it.run) el.addEventListener("click", function () { runCmd(it.run); });
        li.appendChild(el); list.appendChild(li);
        palItems.push(el);
      });
    });
    palSel = Math.min(palSel, Math.max(palItems.length - 1, 0));
    palMark();
  }
  function palMark() {
    palItems.forEach(function (el, i) { el.setAttribute("aria-selected", i === palSel ? "true" : "false"); });
    if (palItems[palSel]) { $("#pal-q").setAttribute("aria-activedescendant", palItems[palSel].id); palItems[palSel].scrollIntoView({ block: "nearest" }); }
  }
  function openPalette() {
    var d = $("#palette");
    if (!d || d.open) return;
    palOrigin = doc.activeElement;
    $("#pal-q").value = ""; palSel = 0;
    palRender();
    d.showModal();
    $("#pal-q").focus();
    if (!index) fetch("/palette", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) { if (j) { index = j; if (d.open) palRender(); } }).catch(function () {});
  }
  function closeDialog(d) {
    if (!d || !d.open) return;
    d.close();
  }
  function runCmd(c) {
    closeDialog($("#palette"));
    if (c === "scan") {
      fetch("/scan", { method: "POST", headers: { "HX-Request": "true" }, credentials: "same-origin" }).then(function () {
        var st = $("#status");
        if (st && window.htmx) window.htmx.ajax("GET", "/status?was=busy", { target: "#status", swap: "outerHTML" });
        fetchScene();
      });
    } else if (c === "alerts") openAlerts();
    else if (c === "theme") toggleTheme();
    else if (c === "still") {
      var v = root.getAttribute("data-still") === "1" ? "0" : "1";
      root.setAttribute("data-still", v); store("argonis-still", v);
      drawScene(true);
    } else if (c === "saver") store("argonis-saver", store("argonis-saver") === "1" ? "0" : "1");
    else if (c === "sober") toggleSober();
  }
  // Mode sobre pour ce seul navigateur (le serveur peut aussi l'imposer à tous).
  function toggleSober() {
    if (root.hasAttribute("data-sober-forced")) return;
    var on = root.getAttribute("data-sober") !== "1";
    if (on) root.setAttribute("data-sober", "1"); else root.removeAttribute("data-sober");
    store("argonis-sober", on ? "1" : "0");
    if (window.Atlas) window.Atlas.render();
    sceneKey = ""; drawScene(true);
    syncSober();
  }
  function syncSober() {
    var on = root.getAttribute("data-sober") === "1", forced = root.hasAttribute("data-sober-forced");
    document.querySelectorAll("[data-sober-toggle]").forEach(function (b) {
      b.setAttribute("aria-pressed", on ? "true" : "false");
      b.disabled = forced;
      var l = b.querySelector("[data-sober-label]");
      if (l) l.textContent = forced ? "Imposé par le réglage du serveur" : on ? "Activé pour ce navigateur" : "Désactivé pour ce navigateur";
    });
  }
  function toggleTheme() {
    var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    store("argonis-theme", next);
    doc.dispatchEvent(new Event("argonis:theme"));
    sceneKey = ""; drawScene(true);
  }

  // ---------------------------------------------------------------- tiroir des alertes
  function openAlerts() {
    var d = $("#alerts");
    if (!d || d.open) return;
    palOrigin = doc.activeElement;
    d.showModal();
    if (window.htmx) window.htmx.trigger("#alerts-body", "load-alerts");
    var c = $("[data-close]", d); if (c) c.focus();
  }

  // ---------------------------------------------------------------- aimant
  // Un bouton marqué data-magnet (quelques-uns, jamais une carte : un texte qui bouge ne se lit
  // plus) est attiré vers le pointeur à moins de 80 px, data-magnet px au plus (4 par défaut),
  // par un ressort amorti qui s'arrête au repos.
  var mags = [];
  function magnets() {
    mags = $$("[data-magnet]").map(function (el) { return { el: el, max: +el.getAttribute("data-magnet") || 4, x: 0, y: 0, vx: 0, vy: 0, tx: 0, ty: 0, run: false }; });
  }
  function magTick(m) {
    m.vx = m.vx * 0.74 + (m.tx - m.x) * 0.2; m.vy = m.vy * 0.74 + (m.ty - m.y) * 0.2;
    m.x += m.vx; m.y += m.vy;
    if (Math.abs(m.tx - m.x) + Math.abs(m.vx) + Math.abs(m.ty - m.y) + Math.abs(m.vy) < 0.05) { m.x = m.tx; m.y = m.ty; m.run = false; }
    m.el.style.transform = m.x || m.y ? "translate(" + Math.round(m.x) + "px," + Math.round(m.y) + "px)" : "";
    if (m.run) requestAnimationFrame(function () { magTick(m); });
  }
  doc.addEventListener("pointermove", function (e) {
    if (still() || e.pointerType === "touch") return;
    mags.forEach(function (m) {
      var r = m.el.getBoundingClientRect(), cx = r.left + r.width / 2, cy = r.top + r.height / 2;
      var dx = e.clientX - cx, dy = e.clientY - cy, d = Math.hypot(Math.max(Math.abs(dx) - r.width / 2, 0), Math.max(Math.abs(dy) - r.height / 2, 0));
      var f = d < 80 ? (1 - d / 80) * 0.3 : 0;
      var tx = Math.max(-m.max, Math.min(m.max, dx * f * 0.25)), ty = Math.max(-m.max, Math.min(m.max, dy * f * 0.25));
      if (d >= 80) { tx = 0; ty = 0; }
      if (tx !== m.tx || ty !== m.ty) { m.tx = tx; m.ty = ty; if (!m.run) { m.run = true; requestAnimationFrame(function () { magTick(m); }); } }
    });
  }, { passive: true });

  // ---------------------------------------------------------------- écran de veille
  var idleT = null;
  function idle() {
    clearTimeout(idleT);
    if (root.getAttribute("data-sober") === "1") return;
    if (store("argonis-saver") !== "1" || doc.body.classList.contains("pre-page")) return;
    idleT = setTimeout(function () { location.href = "/pre?back=" + encodeURIComponent(location.pathname + location.search); }, 10 * 60 * 1000);
  }
  ["pointermove", "keydown", "scroll"].forEach(function (ev) { doc.addEventListener(ev, idle, { passive: true }); });

  // ---------------------------------------------------------------- clavier et clics
  var chord = null;
  doc.addEventListener("keydown", function (e) {
    var tag = (e.target.tagName || "").toLowerCase(), typing = tag === "input" || tag === "textarea" || tag === "select" || e.target.isContentEditable;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openPalette(); return; }
    var pal = $("#palette");
    if (pal && pal.open) {
      if (e.key === "ArrowDown") { e.preventDefault(); palSel = Math.min(palSel + 1, palItems.length - 1); palMark(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); palSel = Math.max(palSel - 1, 0); palMark(); }
      else if (e.key === "Enter" && palItems[palSel]) { e.preventDefault(); palItems[palSel].click(); }
      return;
    }
    if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
    if (doc.body.classList.contains("pre-page") && e.key === "Escape") { leavePre(); return; }
    if (e.key === "/" ) { var q = $("#q"); if (q) { e.preventDefault(); q.focus(); return; } }
    if (chord === "g") {
      chord = null;
      var p = PAGES.filter(function (x) { return x.k === "g " + e.key; })[0];
      if (p) { e.preventDefault(); location.href = p.h; }
      return;
    }
    if (e.key === "g") { chord = "g"; setTimeout(function () { chord = null; }, 900); }
  });
  function leavePre() {
    var back = new URLSearchParams(location.search).get("back");
    location.href = back && back.charAt(0) === "/" && back.charAt(1) !== "/" ? back : "/";
  }
  doc.addEventListener("click", function (e) {
    var t = e.target.closest ? e.target.closest("[data-copy]") : null;
    if (t) {
      var src = $(t.getAttribute("data-copy"));
      if (!src) return;
      var old = t.textContent;
      copyText(src.value || src.textContent).then(function () { t.textContent = "Copié"; },
        function () { if (src.select) { src.focus(); src.select(); } t.textContent = "Ctrl+C pour copier"; });
      setTimeout(function () { t.textContent = old; }, 2000);
      return;
    }
    if (e.target.closest && e.target.closest("[data-palette]")) { openPalette(); return; }
    if (e.target.closest && e.target.closest("[data-alerts]")) { openAlerts(); return; }
    if (e.target.closest && e.target.closest("[data-theme-toggle]")) { toggleTheme(); return; }
    if (e.target.closest && e.target.closest("[data-sober-toggle]")) { toggleSober(); return; }
    if (e.target.closest && e.target.closest("[data-close]")) { closeDialog(e.target.closest("dialog")); return; }
    if (e.target.closest && e.target.closest("[data-leave-pre]")) { e.preventDefault(); leavePre(); return; }
    // clic sur le voile : ferme
    if (e.target.tagName === "DIALOG") {
      var r = e.target.getBoundingClientRect();
      if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) closeDialog(e.target);
    }
    if (e.target.matches && e.target.matches("[data-select-all]")) e.target.select();
  });
  doc.addEventListener("close", function (e) {
    if (e.target.tagName === "DIALOG" && palOrigin && palOrigin.focus) { try { palOrigin.focus(); } catch (err) {} palOrigin = null; }
  }, true);
  doc.addEventListener("input", function (e) { if (e.target.id === "pal-q") { palSel = 0; palRender(); } });

  // Une ancre vers un pli fermé (un geste replié de À faire) l'ouvre.
  function openHash() {
    var id = location.hash ? decodeURIComponent(location.hash.slice(1)) : "", el = id && doc.getElementById(id);
    if (!el) return;
    var opened = false;
    for (var d = el.tagName === "DETAILS" ? el : el.closest("details"); d; d = d.parentElement && d.parentElement.closest("details")) {
      if (!d.open) { d.open = true; opened = true; }
    }
    if (opened) el.scrollIntoView({ block: "start" });
  }
  window.addEventListener("hashchange", openHash);

  // Un panneau de réglages rechargé (enregistrement, attente du collecteur) garde les replis
  // qu'on y avait ouverts : la section de Connecteurs où l'on vient d'enregistrer reste ouverte.
  var keptOpen = null;
  doc.addEventListener("htmx:beforeSwap", function (e) {
    var t = e.detail && e.detail.target;
    if (!t || t.id !== "settings-panel") return;
    keptOpen = [];
    t.querySelectorAll("details[id]").forEach(function (d) { if (d.open) keptOpen.push(d.id); });
  });
  doc.addEventListener("htmx:afterSettle", function () {
    if (!keptOpen) return;
    keptOpen.forEach(function (id) { var d = doc.getElementById(id); if (d && d.tagName === "DETAILS") d.open = true; });
    keptOpen = null;
  });

  // ---------------------------------------------------------------- lecture seule
  // Session ouverte par une passkey de lecture : bandeau, et commandes d'écriture masquées. Le
  // serveur les refuserait de toute façon ; ceci n'évite que des boutons inutiles.
  // Limitée à un dossier, elle ne voit pas les pages de toute la flotte ([data-fleet]).
  function readerMark() {
    var m = /(?:^|;\s*)argonis_lecture=([^;]*)/.exec(doc.cookie);
    return m ? m[1] : "";
  }
  function folderReader() { return readerMark() === "dossier"; }
  function readerMode() {
    var on = readerMark() !== "", folder = folderReader();
    doc.body.classList.toggle("lecture", on);
    $$("[data-reader]").forEach(function (el) { el.hidden = !on; });
    $$("[data-reader-fleet]").forEach(function (el) { el.hidden = folder; });
    $$("[data-reader-folder]").forEach(function (el) { el.hidden = !folder; });
    $$("[data-fleet]").forEach(function (el) { if (folder) el.hidden = true; });
  }

  // Avis qu'on referme une fois pour toutes : <p data-once="clé" hidden> se montre tant que
  // « Ne plus afficher » n'a pas été cliqué sur ce navigateur.
  function onceNotices() {
    $$("[data-once]").forEach(function (n) { n.hidden = store("argonis-once-" + n.getAttribute("data-once")) === "1"; });
  }
  doc.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest("[data-once-close]"), n = b && b.closest("[data-once]");
    if (!n) return;
    store("argonis-once-" + n.getAttribute("data-once"), "1");
    n.hidden = true;
  });

  // Projets sur un téléphone : seul le premier groupe urgent reste ouvert, les autres se
  // déplient d'un geste (leurs cibles sont déjà dans la page). Une ancre rouvre le sien ensuite.
  function phone() { return !!window.matchMedia && window.matchMedia("(max-width: 640px)").matches; }
  function phoneFolds() {
    if (!phone()) return;
    $$("details.pgroup[open]").forEach(function (d, i) { if (i > 0) d.open = false; });
  }
  // Sur téléphone, un seul genre de geste ouvert à la fois dans À faire : ouvrir l'un referme
  // les autres, la page reste une liste courte.
  doc.addEventListener("toggle", function (e) {
    var d = e.target;
    if (!d.open || !d.classList || !d.classList.contains("kind-fold") || !phone()) return;
    $$("details.kind-fold[open]").forEach(function (o) { if (o !== d) o.open = false; });
  }, true);
  // Un lien vers un geste replié dans un genre : le pli s'ouvre (openHash), ses gestes se
  // chargent, puis le geste lui-même s'ouvre.
  doc.addEventListener("htmx:afterSettle", function () {
    var id = location.hash ? decodeURIComponent(location.hash.slice(1)) : "", el = id && doc.getElementById(id);
    if (el && el.closest(".kind-fold")) openHash();
  });

  // ---------------------------------------------------------------- listes
  // Colonnes : chacun masque celles qu'il ne lit pas, ce navigateur s'en souvient (par page).
  function columnsKey() { return "argonis-cols-" + location.pathname.split("/")[1]; }
  function hiddenColumns() { return (store(columnsKey()) || "").split(" ").filter(Boolean); }
  function columns() {
    var grid = $("#grid"), menu = $("[data-cols]"), on = $(".dg-tabs a.on");
    if (on) on.parentElement.scrollLeft = Math.max(0, on.offsetLeft - 24); // la vue allumée reste en vue
    if (!grid) return;
    var off = hiddenColumns();
    $$("[data-col]", grid).forEach(function (h) { grid.classList.toggle("hide-" + h.getAttribute("data-col"), off.indexOf(h.getAttribute("data-col")) >= 0); });
    if (!menu) return;
    var panel = $(".dg-panel", menu), heads = $$("[data-col]", grid).slice(1); // la première reste
    menu.hidden = !heads.length;
    panel.textContent = "";
    heads.forEach(function (h) {
      var key = h.getAttribute("data-col"), label = doc.createElement("label"), box = doc.createElement("input");
      box.type = "checkbox"; box.checked = off.indexOf(key) < 0; box.setAttribute("data-col-toggle", key);
      label.appendChild(box); label.appendChild(doc.createTextNode(h.textContent.replace(/[↑↓]/g, "").trim()));
      panel.appendChild(label);
    });
  }
  doc.addEventListener("change", function (e) {
    var key = e.target.getAttribute && e.target.getAttribute("data-col-toggle");
    if (!key) return;
    var off = hiddenColumns().filter(function (k) { return k !== key; });
    if (!e.target.checked) off.push(key);
    store(columnsKey(), off.join(" "));
    $("#grid").classList.toggle("hide-" + key, !e.target.checked);
  });
  // Les menus se ferment comme des menus : au clic dehors et avec Échap.
  function closeMenus(except) {
    $$("details.dg-pop[open], details.fab[open]").forEach(function (d) { if (!except || !d.contains(except)) d.open = false; });
  }
  doc.addEventListener("click", function (e) { closeMenus(e.target); });
  doc.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && !$("dialog[open]")) {
      var open = $("details.dg-pop[open], details.fab[open]");
      if (open) { open.open = false; $("summary", open).focus(); }
      return;
    }
    // j / k : la ligne suivante, précédente ; Entrée la déplie (c'est un <summary>)
    var tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || e.metaKey || e.ctrlKey || e.altKey || $("dialog[open]")) return;
    if (e.key !== "j" && e.key !== "k") return;
    var rows = $$("#grid details > summary").filter(function (r) { return r.offsetParent && r.parentElement.matches(".frow, .act-row, .noise-group"); });
    if (!rows.length) return;
    var i = rows.indexOf(doc.activeElement), next = rows[Math.max(0, Math.min(rows.length - 1, i < 0 ? 0 : i + (e.key === "j" ? 1 : -1)))];
    e.preventDefault(); next.focus(); next.scrollIntoView({ block: "nearest" });
  });
  doc.addEventListener("htmx:afterRequest", function (e) {
    var t = e.detail && e.detail.elt;
    if (t && t.hasAttribute && t.hasAttribute("data-scan")) { t.textContent = e.detail.successful ? "Analyse demandée" : "La demande a échoué"; fetchScene(); }
  });

  // ---------------------------------------------------------------- démarrage
  function boot() {
    phoneFolds();
    readerMode();
    if (store("argonis-still") === "1") root.setAttribute("data-still", "1");
    clock();
    magnets();
    fetchScene();
    idle();
    syncSober();
    openHash();
    onceNotices();
    columns();
    if (doc.body.classList.contains("pre-page")) setInterval(fetchScene, 60000);
  }
  // ---------------------------------------------------------------- filtre des listes à cocher
  // <input data-filter="#id"> masque les cases de #id dont le libellé ne contient pas la saisie.
  function filterChecks(input) {
    var q = input.value.trim().toLowerCase(), box = $(input.getAttribute("data-filter"));
    if (!box) return;
    $$("label", box).forEach(function (l) { l.hidden = q !== "" && l.textContent.toLowerCase().indexOf(q) < 0; });
  }
  doc.addEventListener("input", function (e) { if (e.target.hasAttribute && e.target.hasAttribute("data-filter")) filterChecks(e.target); });
  doc.addEventListener("htmx:afterSettle", function () { $$("[data-filter]").forEach(filterChecks); });

  doc.addEventListener("DOMContentLoaded", boot);
  doc.addEventListener("htmx:afterSettle", function (e) {
    clock(); magnets(); syncSober(); readerMode(); onceNotices(); columns();
    if (e.target === doc.body) { phoneFolds(); fetchScene(); window.scrollTo(0, 0); openHash(); }
  });
  doc.addEventListener("argonis:resize", function () { drawScene(true); });
  setInterval(clock, 15000);
  setInterval(function () { if (sceneState && halfHour() !== sceneHour) drawScene(true); }, 60000);
  // le pré se recalcule quand une analyse se termine (le statut se rafraîchit tout seul)
  doc.addEventListener("htmx:afterSwap", function (e) { if (e.target && e.target.id === "status") fetchScene(); });

  // Un pli chargé à l'ouverture (détail d'un geste, cibles d'un groupe de Projets) dont la
  // requête échoue : htmx ne remplace rien et « intersect once » ne relance pas. Le pli le dit
  // au lieu de rester sur « Chargement… ».
  function lazyFailed(e) {
    var el = e.detail && e.detail.elt, box = el && el.closest && el.closest(".ar-lazy, .pg-lazy, .kind-lazy");
    if (!box) return;
    var p = doc.createElement("p"), a = doc.createElement("a");
    p.className = "muted small";
    p.textContent = (box.classList.contains("pg-lazy") ? "Les cibles n'ont pas pu se charger" : box.classList.contains("kind-lazy") ? "Les gestes n'ont pas pu se charger" : "Le détail n'a pas pu se charger") + " : ";
    a.href = location.pathname + location.search; // sans l'ancre, qui ne rechargerait pas
    a.textContent = "recharger";
    p.appendChild(a);
    box.replaceChildren(p);
  }
  doc.addEventListener("htmx:responseError", lazyFailed);
  doc.addEventListener("htmx:sendError", lazyFailed);

  // Formulaires sans rien à remplacer (hx-swap="none", marqués data-said) : ce que le serveur
  // répond, refus ou ce qui vient d'être fait, s'écrit près du bouton. Quand il relit la page
  // (HX-Refresh : succès, ou liste changée depuis l'affichage), le texte attend le rechargement
  // et se place près du même formulaire, ou en tête de sa machine (data-said-home) s'il a
  // disparu, ou sous le titre de la page.
  var SAID = "argonis-said";
  function sayNear(host, text, bad, where) {
    var at = (host.closest(".hero-actions") || host), next = at.nextElementSibling;
    if (next && next.hasAttribute("data-said-msg")) next.remove();
    var p = doc.createElement("p");
    p.className = "small " + (bad ? "err-text" : "ok-text");
    p.setAttribute("role", bad ? "alert" : "status");
    p.setAttribute("data-said-msg", "");
    p.textContent = text.charAt(0).toUpperCase() + text.slice(1);
    if (host.hasAttribute("data-said-home")) {
      var head = $(".machine-head", host) || $("h1", host);
      if (head) head.after(p); else host.prepend(p);
    } else at.after(p);
    if (p.scrollIntoView) p.scrollIntoView({ block: where || "nearest" });
  }
  function saidHost(key) {
    var all = $$("[data-said]").concat($$("[data-said-home]"));
    for (var i = 0; i < all.length; i++) if (all[i].getAttribute("data-said") === key) return all[i];
    for (i = 0; i < all.length; i++) if (all[i].getAttribute("data-said-home") === key) return all[i];
    return $('[data-said-home="*"]');
  }
  doc.addEventListener("htmx:beforeOnLoad", function (e) {
    var el = e.detail && e.detail.elt, x = e.detail && e.detail.xhr, host = el && el.closest && el.closest("[data-said]");
    if (!host || !x) return;
    var text = (x.responseText || "").trim(), bad = x.status >= 400;
    if (!text && bad) text = "Échec (" + x.status + ") : rien n'a été fait.";
    if (!text) return;
    if (x.getResponseHeader("HX-Refresh") === "true") {
      try {
        sessionStorage.setItem(SAID, JSON.stringify({ k: host.getAttribute("data-said"), t: text, bad: bad }));
        // le navigateur rendrait l'ancienne position après coup, loin du message si la page a raccourci
        history.scrollRestoration = "manual";
      } catch (err) { /* sans stockage, le rechargement suffit */ }
      return;
    }
    sayNear(host, text, bad);
  });
  doc.addEventListener("htmx:sendError", function (e) {
    var el = e.detail && e.detail.elt, host = el && el.closest && el.closest("[data-said]");
    if (host) sayNear(host, "Le serveur ne répond pas : rien n'a été fait.", true);
  });
  // Une page qui suit un état du collecteur (data-watch : son adresse, data-stamp : l'état
  // affiché) se relit seule quand il change : un passage fini après « Contrôler maintenant »,
  // ou arrivé pendant qu'on la lit. Pas pendant une saisie : une case décochée ou une
  // justification commencée seraient perdues ; la page le dit alors, sans se relire.
  var dirty = false;
  doc.addEventListener("input", function (e) { if (e.target.closest && e.target.closest("main form")) dirty = true; });
  doc.addEventListener("change", function (e) { if (e.target.closest && e.target.closest("main form")) dirty = true; });
  function watch() {
    var w = $("[data-watch]");
    if (!w || doc.hidden) return;
    fetch(w.getAttribute("data-watch"), { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.ok ? r.text() : ""; }).then(function (v) {
      if (!v || v === w.getAttribute("data-stamp")) return;
      if (!dirty) { location.reload(); return; }
      w.setAttribute("data-stamp", v);
      var home = $('[data-said-home="*"]');
      if (home && !$("[data-watch-note]")) {
        var p = doc.createElement("p"), a = doc.createElement("a");
        p.className = "small"; p.setAttribute("role", "status"); p.setAttribute("data-watch-note", "");
        p.textContent = "Un nouveau passage est arrivé : ";
        a.href = location.pathname + location.search; a.textContent = "relire la page";
        p.appendChild(a); home.appendChild(p);
      }
    }).catch(function () { /* hors ligne : on réessaie au prochain tour */ });
  }
  setInterval(watch, 5000);

  doc.addEventListener("DOMContentLoaded", function () {
    var s = null;
    try { s = JSON.parse(sessionStorage.getItem(SAID) || "null"); sessionStorage.removeItem(SAID); } catch (err) { s = null; }
    var host = s && s.t && saidHost(s.k);
    if (s) window.addEventListener("load", function () { setTimeout(function () { history.scrollRestoration = "auto"; }, 0); });
    if (host) sayNear(host, s.t, s.bad, "center");
  });
})();
