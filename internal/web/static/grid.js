// Les listes (templates/list.html) : ce que le serveur ne peut pas rendre. Colonnes et largeurs,
// vues enregistrées, menu d'une ligne, recherche dans les choix, clavier. Tout ce qui se retient
// reste dans ce navigateur, par page. Sans ce fichier, les listes restent des liens et des
// formulaires ordinaires.
(function () {
  "use strict";
  var doc = document;
  function $(s, r) { return (r || doc).querySelector(s); }
  function $$(s, r) { return Array.prototype.slice.call((r || doc).querySelectorAll(s)); }
  function el(tag, attrs, text) {
    var n = doc.createElement(tag);
    for (var k in attrs || {}) n.setAttribute(k, attrs[k]);
    if (text) n.textContent = text;
    return n;
  }
  function section() { return location.pathname.split("/")[1] || "accueil"; }
  function read(name, fallback) {
    try { var v = JSON.parse(localStorage.getItem("argonis-" + name + "-" + section())); return v || fallback; } catch (e) { return fallback; }
  }
  function write(name, value) {
    try { localStorage.setItem("argonis-" + name + "-" + section(), JSON.stringify(value)); } catch (e) { /* stockage refusé : rien n'est retenu */ }
  }
  // boost : un lien ajouté ici remplace la liste comme ceux du serveur.
  function boost(n) {
    var a = { "hx-boost": "true", "hx-target": "#grid", "hx-select": "#grid", "hx-select-oob": "#hero-title,#export-menu", "hx-indicator": "#grid", "hx-swap": "outerHTML show:none" };
    for (var k in a) n.setAttribute(k, a[k]);
  }

  // ---------------------------------------------------------------- colonnes et largeurs
  // Les largeurs se posent sur le tableau, pas sur #grid : au remplacement, htmx recopie le style
  // des éléments qui ont un identifiant, ce que la CSP refuse.
  function table(grid) { return $(".flist, .tgrid", grid); }
  function columns() {
    var grid = $("#grid");
    if (!grid) return;
    var off = read("cols", []), widths = read("widths", {}), heads = $$("[data-col]", grid), menu = $("[data-cols]", grid);
    heads.forEach(function (h) {
      var key = h.getAttribute("data-col");
      grid.classList.toggle("hide-" + key, off.indexOf(key) >= 0);
      var list = table(grid);
      if (list && widths[key] > 0) list.style.setProperty("--w-" + key, "0 0 " + widths[key] + "px");
      if (!$(".dg-rsz", h)) resizer(grid, h, key);
    });
    if (!menu) return;
    var panel = $(".dg-panel", menu);
    menu.hidden = heads.length < 2;
    panel.textContent = "";
    heads.slice(1).forEach(function (h) { // la première reste
      var key = h.getAttribute("data-col"), label = el("label"), box = el("input", { type: "checkbox", "data-col-toggle": key });
      box.checked = off.indexOf(key) < 0;
      label.appendChild(box);
      label.appendChild(doc.createTextNode(h.textContent.replace(/[↑↓]/g, "").trim()));
      panel.appendChild(label);
    });
  }
  var resized = false;
  function resizer(grid, head, key) {
    var grip = el("span", { "class": "dg-rsz", "aria-hidden": "true", title: "Glisser pour élargir, double-clic pour revenir" });
    head.appendChild(grip);
    head.setAttribute("draggable", "false");
    grip.addEventListener("pointerdown", function (e) {
      if (e.button !== 0) return;
      e.preventDefault();
      var x = e.clientX, from = head.getBoundingClientRect().width, width = 0;
      function move(ev) {
        width = Math.round(Math.max(64, Math.min(640, from + ev.clientX - x)));
        table(grid).style.setProperty("--w-" + key, "0 0 " + width + "px");
      }
      function end() {
        grip.removeEventListener("pointermove", move);
        grip.removeEventListener("pointerup", end);
        grip.removeEventListener("pointercancel", end);
        grip.classList.remove("drag");
        doc.body.classList.remove("resizing");
        if (width) { var w = read("widths", {}); w[key] = width; write("widths", w); }
        resized = true;
        setTimeout(function () { resized = false; }, 0);
      }
      grip.setPointerCapture(e.pointerId);
      grip.classList.add("drag");
      doc.body.classList.add("resizing");
      grip.addEventListener("pointermove", move);
      grip.addEventListener("pointerup", end);
      grip.addEventListener("pointercancel", end);
    });
    grip.addEventListener("dblclick", function (e) {
      e.preventDefault(); e.stopPropagation();
      var w = read("widths", {}); delete w[key]; write("widths", w);
      table(grid).style.removeProperty("--w-" + key);
    });
  }
  // Le clic qui suit un geste sur la poignée ne trie pas.
  doc.addEventListener("click", function (e) {
    if (resized || (e.target.classList && e.target.classList.contains("dg-rsz"))) { e.preventDefault(); e.stopPropagation(); }
  }, true);

  // ---------------------------------------------------------------- vues enregistrées
  function viewQuery() {
    var p = new URLSearchParams(location.search);
    ["offset", "rows", "ajout", "op", "v"].forEach(function (k) { p.delete(k); });
    return p.toString();
  }
  function views() {
    var nav = $("#grid .dg-tabs"), tools = $("#grid .dg-tools");
    if (!nav || !tools) return;
    $$(".dg-view", nav).concat($$(".dg-save", tools)).forEach(function (n) { n.remove(); });
    var saved = read("views", []), current = viewQuery(), known = false;
    saved.forEach(function (v, i) {
      var box = el("span", { "class": "dg-view" }), a = el("a", { href: location.pathname + "?" + v.q }, v.n);
      var x = el("button", { type: "button", "data-view-drop": String(i), "aria-label": "Supprimer la vue " + v.n, title: "Supprimer cette vue" }, "×");
      if (v.q === current) {
        known = true;
        $$("a.on", nav).forEach(function (o) { o.classList.remove("on"); o.removeAttribute("aria-current"); });
        a.className = "on"; a.setAttribute("aria-current", "true");
      }
      box.appendChild(a); box.appendChild(x); nav.appendChild(box);
      if (window.htmx) window.htmx.process(box);
    });
    var filtered = /(^|&)(f|q|tri)=/.test(current);
    if (!filtered || known || saved.length >= 12) return;
    var save = el("details", { "class": "dg-pop dg-save" }), form = el("form");
    save.appendChild(el("summary", {}, "Enregistrer la vue"));
    var panel = el("div", { "class": "dg-panel" });
    form.appendChild(el("input", { type: "text", name: "nom", maxlength: "40", required: "", placeholder: "Nom de la vue", "aria-label": "Nom de la vue", autocomplete: "off" }));
    form.appendChild(el("button", { type: "submit", "class": "btn dense" }, "Enregistrer"));
    form.addEventListener("submit", function (e) {
      e.preventDefault(); e.stopPropagation();
      var name = form.elements.nom.value.trim();
      if (!name) return;
      var list = read("views", []); list.push({ n: name, q: viewQuery() }); write("views", list);
      views();
    });
    panel.appendChild(form); save.appendChild(panel);
    tools.insertBefore(save, $(".dg-push", tools));
  }

  // ---------------------------------------------------------------- menu d'une ligne
  var menuBox = null;
  function closeContext() { if (menuBox) { menuBox.remove(); menuBox = null; } }
  function address(field, op, value) {
    var u = new URL(location.href);
    ["offset", "rows", "ajout", "op", "v"].forEach(function (k) { u.searchParams.delete(k); });
    // « Ne montrer que » remplace ce qui incluait déjà ce champ (deux « est » s'additionneraient) ;
    // « Masquer » ne retire que ce qui désignait la même valeur.
    var rules = u.searchParams.getAll("f").filter(function (r) {
      var p = r.split(":"), v = p.slice(2).join(":");
      if (p[0] !== field) return true;
      return op === "sauf" ? v !== value : p[1] === "sauf" && v !== value;
    });
    u.searchParams.delete("f");
    rules.concat(field + ":" + op + ":" + value).forEach(function (r) { u.searchParams.append("f", r); });
    u.hash = "";
    return u.pathname + u.search;
  }
  function classValue(n, prefix) {
    var m = n && (" " + n.getAttribute("class") + " ").match(new RegExp(" " + prefix + "-([a-z]+) "));
    return m ? m[1] : "";
  }
  // facts : ce que la ligne sait d'elle-même, colonne par colonne.
  function facts(row) {
    var out = {}, text = function (s) { var n = $(s, row); return n ? n.textContent.trim() : ""; };
    function add(col, field, value, label) { if (value) out[col] = { field: field, value: value, label: label || value }; }
    if (row.classList.contains("b-row")) {
      add("composant", "composant", text(".c-composant code"));
      add("type", "type", text(".c-type"));
      add("depot", "depot", text(".c-depot"));
      return out;
    }
    if (row.classList.contains("v-row")) {
      add("nature", "nature", row.getAttribute("data-nature"), text(".c-nature"));
      add("paquet", "paquet", text(".c-paquet code"));
      add("source", "source", text(".c-source"));
      return out;
    }
    if (row.classList.contains("tg-row")) {
      add("cible", "cible", text(".c-cible b"));
      add("projet", "projet", text(".c-projet"));
      add("machine", "machine", text(".c-machine"));
      return out;
    }
    // Une ligne d'intrusion dit elle-même sa machine, sa nature et sa gravité.
    if (row.parentElement.classList.contains("ix-row")) {
      var node = row.getAttribute("data-machine"), grave = row.getAttribute("data-gravite");
      if (node && node.indexOf(", ") < 0) add("machine", "machine", node);
      add("nature", "nature", row.getAttribute("data-nature"), text(".c-nature").split(" · ")[0]);
      if (grave) add("gravite", "gravite", grave);
      return out;
    }
    // Une ligne de gestes : son genre, qui se filtre.
    if (row.parentElement.classList.contains("act-row")) {
      add("genre", "genre", row.getAttribute("data-genre"), text(".c-genre"));
      return out;
    }
    // Une ligne groupée réunit plusieurs failles : ni cible unique, ni correctif commun.
    var family = row.parentElement.classList.contains("frow-family");
    add("faille", "faille", text(".c-faille a"));
    add("paquet", "paquet", text(".c-paquet code"));
    if (section() !== "targets") {
      var where = $(".c-ou", row), first = where && where.firstChild ? where.firstChild.textContent.trim() : "";
      if (!family || first.indexOf(", ") < 0) add("ou", "cible", first);
    }
    var sev = $(".c-gravite .sev", row);
    add("gravite", "gravite", classValue(sev, "sev"), sev ? sev.textContent.trim().split(/\s+/)[0] : "");
    var level = classValue(row.parentElement, "prio");
    add("priorite", "priorite", level);
    var fix = family ? "" : text(".c-correctif");
    if (fix) add("correctif", "correctif", fix.charAt(0) === "→" ? "oui" : "non", fix.charAt(0) === "→" ? "avec correctif" : "sans correctif");
    return out;
  }
  var titles = { composant: "le composant", type: "le type de montée", depot: "le dépôt", source: "la source", nature: "la nature", genre: "le genre", faille: "la faille", paquet: "le paquet", ou: "la cible", cible: "la cible", projet: "le projet", machine: "la machine", gravite: "la gravité", priorite: "la priorité", correctif: "le correctif" };
  function context(row, column, x, y) {
    closeContext();
    // Seuls les champs que cette liste sait filtrer : ceux de « + Filtre », texte ou choix.
    var all = facts(row), ops = {};
    $$("#grid .dg-add input[name=ajout]").forEach(function (i) {
      var sense = i.form.elements.op, first = sense && (sense.options ? sense.options[0].value : sense.value);
      if (first === "est" || first === "contient") ops[i.value] = first;
    });
    Object.keys(all).forEach(function (k) { all[k].op = ops[all[k].field]; });
    var keys = (all[column] ? [column] : ["genre", "paquet", "nature", "source", "machine", "gravite", "cible", "projet"]).filter(function (k) { return all[k] && all[k].op; });
    var box = el("div", { "class": "dg-ctx", role: "menu", "aria-label": "Actions sur la ligne" });
    boost(box);
    keys.forEach(function (k) {
      var f = all[k];
      box.appendChild(el("a", { role: "menuitem", href: address(f.field, f.op, f.value) }, "Ne montrer que " + titles[k] + " « " + f.label + " »"));
      box.appendChild(el("a", { role: "menuitem", href: address(f.field, "sauf", f.value) }, "Masquer " + titles[k] + " « " + f.label + " »"));
    });
    if (keys.length) box.appendChild(el("hr"));
    var link = row.matches("a") ? row : $(".c-faille a, .f-what a, .c-annonce a", row);
    if (link) box.appendChild(el("a", { role: "menuitem", href: link.getAttribute("href"), target: "_blank", rel: "noopener", "hx-boost": "false" }, "Ouvrir dans un nouvel onglet"));
    var copy = all[column] || all.faille || all.cible;
    if (copy && navigator.clipboard) {
      var b = el("button", { type: "button", role: "menuitem" }, "Copier « " + copy.label + " »");
      b.addEventListener("click", function () { navigator.clipboard.writeText(copy.label); closeContext(); });
      box.appendChild(b);
    }
    doc.body.appendChild(box);
    if (window.htmx) window.htmx.process(box);
    var r = box.getBoundingClientRect();
    box.style.left = Math.max(8, Math.min(x, window.innerWidth - r.width - 8)) + "px";
    box.style.top = Math.max(8, Math.min(y, window.innerHeight - r.height - 8)) + "px";
    menuBox = box;
    var first = $("[role=menuitem]", box);
    if (first) first.focus({ preventScroll: true });
  }
  // rowAt : la ligne d'une liste filtrable sous la cible, s'il y en a une.
  function rowAt(t) { return $("#grid .dg-add") && t.closest ? t.closest("#grid .frow > summary, #grid .tg-row") : null; }
  doc.addEventListener("contextmenu", function (e) {
    var row = rowAt(e.target);
    if (!row || e.shiftKey) return; // Maj + clic droit : le menu du navigateur
    if (row.matches("summary") && e.target.closest("a")) return;
    e.preventDefault();
    var cell = e.target.closest("[class*='c-']"), m = cell && cell.getAttribute("class").match(/(?:^|\s)c-([a-z]+)/);
    var r = row.getBoundingClientRect();
    context(row, m ? m[1] : "", e.clientX || r.left + 40, e.clientY || r.bottom);
  });
  window.addEventListener("scroll", closeContext, { passive: true });

  // ---------------------------------------------------------------- menus, choix, clavier
  function closePops(except) {
    $$("details.dg-pop[open], details.fab[open]").forEach(function (d) { if (!except || !d.contains(except)) d.open = false; });
  }
  var chipGone = false, gPressed = 0;
  doc.addEventListener("click", function (e) {
    var t = e.target;
    closePops(t);
    if (menuBox) { if (!menuBox.contains(t) || t.closest("a")) setTimeout(closeContext, 0); }
    if (t.closest && t.closest("[data-chip-x]")) chipGone = true;
    var drop = t.getAttribute && t.getAttribute("data-view-drop");
    if (drop !== null && drop !== undefined) {
      var list = read("views", []); list.splice(Number(drop), 1); write("views", list); views();
    }
  });
  function plain(s) { return s.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase(); }
  doc.addEventListener("input", function (e) {
    if (!e.target.classList || !e.target.classList.contains("dg-find")) return;
    var needle = plain(e.target.value);
    $$(".dg-choices label", e.target.form).forEach(function (l) { l.hidden = plain(l.textContent).indexOf(needle) < 0; });
  });
  doc.addEventListener("change", function (e) {
    var t = e.target;
    var key = t.getAttribute && t.getAttribute("data-col-toggle");
    if (key) {
      var off = read("cols", []).filter(function (k) { return k !== key; });
      if (!t.checked) off.push(key);
      write("cols", off);
      $("#grid").classList.toggle("hide-" + key, !t.checked);
      return;
    }
    var apply = t.form && $("[data-apply]", t.form);
    if (apply && t.type === "checkbox") {
      var n = $$(".dg-choices input:checked", t.form).length;
      apply.textContent = n ? "Appliquer (" + n + ")" : "Appliquer";
    }
  });
  doc.addEventListener("keydown", function (e) {
    if ($("dialog[open]")) return;
    if (e.key === "Escape") {
      if (menuBox) { closeContext(); return; }
      var open = $$("details.dg-pop[open], details.fab[open]").pop();
      if (open) { open.open = false; $("summary", open).focus(); }
      return;
    }
    if (menuBox && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      var items = $$("[role=menuitem]", menuBox), at = items.indexOf(doc.activeElement);
      e.preventDefault();
      items[(at + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length].focus();
      return;
    }
    // Le menu de la ligne au clavier : la touche Menu, ou Maj + F10.
    var line = (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) && rowAt(e.target);
    if (line) {
      e.preventDefault();
      var at = line.getBoundingClientRect();
      context(line, "", at.left + 40, at.bottom);
      return;
    }
    var tag = (e.target.tagName || "").toLowerCase();
    if (tag === "input" || tag === "textarea" || tag === "select" || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "g") { gPressed = Date.now(); return; }
    if (Date.now() - gPressed < 1200) return; // « g » puis une lettre : un raccourci de navigation
    if (e.key === "f") {
      var add = $("#grid .dg-add");
      if (add) { e.preventDefault(); add.open = true; var s = $(".dg-field > summary", add); if (s) s.focus(); }
      return;
    }
    // j / k : la ligne suivante, précédente ; Entrée la déplie ou l'ouvre.
    if (e.key !== "j" && e.key !== "k") return;
    var rows = $$("#grid details > summary, #grid .tg-row").filter(function (r) { return r.offsetParent && (r.matches(".tg-row") || r.parentElement.matches(".frow, .act-row, .noise-group")); });
    if (!rows.length) return;
    var i = rows.indexOf(doc.activeElement), next = rows[Math.max(0, Math.min(rows.length - 1, i < 0 ? 0 : i + (e.key === "j" ? 1 : -1)))];
    e.preventDefault(); next.focus(); next.scrollIntoView({ block: "nearest" });
  });

  // La réponse d'une recherche remplace aussi son champ : si la frappe a repris entre-temps, elle
  // est périmée et on l'ignore, la suivante arrive.
  doc.addEventListener("htmx:beforeSwap", function (e) {
    var from = e.detail.requestConfig && e.detail.requestConfig.elt, input = $("#q");
    if (!input || !from || !from.matches || !from.matches("form.dg-search")) return;
    var sent = new URL(e.detail.pathInfo.finalRequestPath, location.href).searchParams.get("q");
    if ((sent || "") !== input.value) e.detail.shouldSwap = false;
  });

  // Une référence à valider : son bouton dit combien de lignes sont cochées.
  function picked() {
    $$("#grid .ix-bar form[id]").forEach(function (f) {
      var n = $$('#grid input[form="' + f.id + '"]:checked').length, b = $("button", f);
      b.textContent = n ? "Valider la sélection (" + n + ")" : "Valider la sélection";
      b.disabled = !n && $$('#grid input[form="' + f.id + '"]').length > 0;
    });
  }
  doc.addEventListener("change", function (e) { if (e.target.name === "lot") picked(); });

  // ---------------------------------------------------------------- démarrage
  function setup() {
    var on = $(".dg-tabs a.on");
    if (on) on.parentElement.scrollLeft = Math.max(0, on.offsetLeft - 24); // la vue allumée reste en vue
    columns();
    views();
    picked();
  }
  setup();
  // Les lignes montent à la première arrivée seulement : un tri ou un filtre les remplace sans effet.
  var grid = $("#grid");
  if (grid) { grid.classList.add("reveal"); setTimeout(function () { grid.classList.remove("reveal"); }, 300); }
  doc.addEventListener("htmx:afterSettle", function () {
    closeContext();
    setup();
    if (chipGone) { // la puce retirée avait le focus : il revient à « + Filtre », sinon à la recherche
      chipGone = false;
      var back = $("#grid .dg-add > summary") || $("#q");
      if (back) back.focus({ preventScroll: true });
    }
  });
  window.addEventListener("popstate", function () { setTimeout(setup, 50); });
})();
