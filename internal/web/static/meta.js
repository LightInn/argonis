// Metasquares d'Atlas (desktop/docs/theme-atlas.md § 6), portés de desktop/…/ui/meta.rs.
// Des rectangles aux angles vifs qui fusionnent avec leurs voisins proches d'un même groupe
// par un pont tramé (Atkinson). Le calcul se fait en pixels de l'écran, sans lissage.
//
// Trois scènes, décrites par le serveur dans data-meta (JSON) :
//   - "map" : une île par projet, une case par cible, couleur = l'action la plus pressante ;
//   - "gauge" : la barre d'une action, failles corrigées fusionnées avec celles qui restent ;
//   - "frieze" : la frise des jours de l'historique, traitées et nouvelles.
(function () {
  "use strict";

  // Distance euclidienne exacte au carré (Felzenszwalb et Huttenlocher).
  function edt(grid, w, h) {
    var INF = 1e12, n = Math.max(w, h);
    var d = new Float64Array(w * h), f = new Float64Array(n), z = new Float64Array(n + 1),
      v = new Int32Array(n), out = new Float64Array(n);
    for (var i = 0; i < w * h; i++) d[i] = grid[i] ? 0 : INF;
    function pass(len) {
      var k = 0; v[0] = 0; z[0] = -INF; z[1] = INF;
      for (var q = 1; q < len; q++) {
        var s;
        for (;;) {
          var vk = v[k];
          s = ((f[q] + q * q) - (f[vk] + vk * vk)) / (2 * q - 2 * vk);
          if (s <= z[k] && k > 0) k--; else break;
        }
        k++; v[k] = q; z[k] = s; z[k + 1] = INF;
      }
      k = 0;
      for (var p = 0; p < len; p++) {
        while (z[k + 1] < p) k++;
        var dq = p - v[k];
        out[p] = dq * dq + f[v[k]];
      }
    }
    for (var x = 0; x < w; x++) {
      for (var y = 0; y < h; y++) f[y] = d[y * w + x];
      pass(h);
      for (y = 0; y < h; y++) d[y * w + x] = out[y];
    }
    for (y = 0; y < h; y++) {
      for (x = 0; x < w; x++) f[x] = d[y * w + x];
      pass(w);
      for (x = 0; x < w; x++) d[y * w + x] = out[x];
    }
    return d;
  }

  // Trame Atkinson : densité 0..1 (négative : hors trame) → cases allumées.
  var KER = [[1, 0], [2, 0], [-1, 1], [0, 1], [1, 1], [0, 2]];
  function atkinson(dens, w, h) {
    var on = new Uint8Array(w * h), e = new Float32Array(w * h);
    for (var y = 0; y < h; y++) for (var x = 0; x < w; x++) {
      var j = y * w + x;
      if (dens[j] < 0) continue;
      var val = dens[j] + e[j], o = val >= 0.5;
      on[j] = o ? 1 : 0;
      var err = (val - (o ? 1 : 0)) / 8;
      for (var t = 0; t < 6; t++) {
        var xx = x + KER[t][0], yy = y + KER[t][1];
        if (xx >= 0 && xx < w && yy < h) {
          var kk = yy * w + xx;
          if (dens[kk] >= 0) e[kk] += err;
        }
      }
    }
    return on;
  }

  function cheb(r, px, py) {
    return Math.max(Math.abs(px - r.x - r.w / 2) - r.w / 2, Math.abs(py - r.y - r.h / 2) - r.h / 2);
  }

  // squares : [{x, y, w, h, fill: [r, g, b, a], group}] en points. Renvoie ImageData.
  function render(ctx, W, H, squares, o, scale) {
    var k = Math.max(o.k * scale, 1), pad = Math.ceil(k) + 2;
    var ow = Math.max(1, Math.ceil(W * scale)), oh = Math.max(1, Math.ceil(H * scale));
    var cw = ow + 2 * pad, ch = oh + 2 * pad, off = pad;
    var rects = squares.map(function (q) {
      return { x: Math.round(q.x * scale) + off, y: Math.round(q.y * scale) + off,
        w: Math.max(1, Math.round(q.w * scale)), h: Math.max(1, Math.round(q.h * scale)), fill: q.fill, key: q.fill.join(",") };
    });
    var owner = new Int32Array(cw * ch).fill(-1);
    var groups = {};
    squares.forEach(function (q, i) { (groups[q.group] = groups[q.group] || []).push(i); });
    var blend = (o.blend || 0) * scale;
    Object.keys(groups).forEach(function (g) {
      var idx = groups[g];
      var bx0 = Infinity, by0 = Infinity, bx1 = -Infinity, by1 = -Infinity;
      idx.forEach(function (i) {
        var q = rects[i];
        bx0 = Math.min(bx0, q.x - k); by0 = Math.min(by0, q.y - k);
        bx1 = Math.max(bx1, q.x + q.w + k); by1 = Math.max(by1, q.y + q.h + k);
      });
      var gx = Math.max(0, Math.floor(bx0)), gy = Math.max(0, Math.floor(by0));
      var lw = Math.min(Math.ceil(bx1) + 1, cw) - gx, lh = Math.min(Math.ceil(by1) + 1, ch) - gy;
      if (lw <= 0 || lh <= 0) return;
      var ln = lw * lh;
      var dist = new Float32Array(ln).fill(1e9), raw = new Float32Array(ln).fill(1e9), arg = new Int32Array(ln).fill(-1),
        raw2 = new Float32Array(ln).fill(1e9), arg2 = new Int32Array(ln).fill(-1);
      idx.forEach(function (i) {
        var q = rects[i], hw = q.w / 2, hh = q.h / 2, cx = q.x + hw, cy = q.y + hh;
        var x0 = Math.max(Math.floor(q.x - k), gx), x1 = Math.min(Math.ceil(q.x + q.w + k), gx + lw - 1);
        var y0 = Math.max(Math.floor(q.y - k), gy), y1 = Math.min(Math.ceil(q.y + q.h + k), gy + lh - 1);
        for (var y = y0; y <= y1; y++) for (var x = x0; x <= x1; x++) {
          var qx = Math.abs(x + 0.5 - cx) - hw, qy = Math.abs(y + 0.5 - cy) - hh;
          var d = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0);
          var j = (y - gy) * lw + (x - gx), a = dist[j];
          var hk = Math.max(k - Math.abs(a - d), 0) / k;
          dist[j] = Math.min(a, d) - hk * hk * k * 0.25;
          if (d < raw[j]) {
            if (arg[j] >= 0 && rects[arg[j]].key !== q.key) { raw2[j] = raw[j]; arg2[j] = arg[j]; }
            else if (arg2[j] >= 0 && rects[arg2[j]].key === q.key) { raw2[j] = 1e9; arg2[j] = -1; }
            raw[j] = d; arg[j] = i;
          } else if (rects[arg[j]].key !== q.key && d < raw2[j]) { raw2[j] = d; arg2[j] = i; }
        }
      });
      var inU = new Uint8Array(ln);
      for (var j = 0; j < ln; j++) inU[j] = raw[j] <= 0 ? 1 : 0;
      var r = k * 0.5, r2 = r * r;
      var d1 = edt(inU, lw, lh), outD = new Uint8Array(ln);
      for (j = 0; j < ln; j++) outD[j] = d1[j] >= r2 ? 1 : 0;
      var d2 = edt(outD, lw, lh);
      var dens = new Float32Array(ln).fill(-1);
      for (j = 0; j < ln; j++) {
        if (arg[j] < 0 || inU[j] || dist[j] > 0 || d2[j] < r2) continue;
        var dep = Math.min(-dist[j] / (k * 0.25), 1);
        if (dep < 0.04) continue;
        var near = 1 - raw[j] / (raw[j] - dist[j] + 1e-6);
        dens[j] = dep * 0.45 + near * 0.55;
      }
      var on = atkinson(dens, lw, lh), filled = new Uint8Array(ln);
      for (j = 0; j < ln; j++) filled[j] = inU[j] || on[j];
      var mix = new Float32Array(ln).fill(-1);
      if (blend > 0) for (j = 0; j < ln; j++) {
        if (!filled[j] || arg2[j] < 0 || raw2[j] >= 1e8) continue;
        var px = gx + (j % lw) + 0.5, py = gy + Math.floor(j / lw) + 0.5;
        var A = rects[arg[j]], B = rects[arg2[j]];
        var gapX = Math.max(B.x - (A.x + A.w), A.x - (B.x + B.w)), gapY = Math.max(B.y - (A.y + A.h), A.y - (B.y + B.h));
        var gg = Math.max(gapX, gapY, 0);
        var p = 0.5 + (cheb(A, px, py) - cheb(B, px, py)) / (2 * Math.max(blend, gg));
        if (p > 0) mix[j] = Math.min(p, 1);
      }
      var swap = atkinson(mix, lw, lh);
      for (j = 0; j < ln; j++) if (filled[j]) {
        owner[(gy + Math.floor(j / lw)) * cw + gx + (j % lw)] = swap[j] ? arg2[j] : arg[j];
      }
    });
    var img = ctx.createImageData(ow, oh), px8 = img.data;
    if (o.shadow) {
      var sx = Math.round(o.shadow.dx * scale), sy = Math.round(o.shadow.dy * scale), sd = new Float32Array(ow * oh).fill(-1);
      for (var y = 0; y < oh; y++) for (var x = 0; x < ow; x++) {
        var gxp = x + pad, gyp = y + pad, srcx = gxp - sx, srcy = gyp - sy;
        if (srcx < 0 || srcy < 0 || srcx >= cw || srcy >= ch) continue;
        if (owner[srcy * cw + srcx] >= 0 && owner[gyp * cw + gxp] < 0) sd[y * ow + x] = o.shadow.level;
      }
      var son = atkinson(sd, ow, oh), sc = o.shadow.color;
      for (var i2 = 0; i2 < ow * oh; i2++) if (son[i2]) { px8[i2 * 4] = sc[0]; px8[i2 * 4 + 1] = sc[1]; px8[i2 * 4 + 2] = sc[2]; px8[i2 * 4 + 3] = sc[3]; }
    }
    for (y = 0; y < oh; y++) for (x = 0; x < ow; x++) {
      var id = owner[(y + pad) * cw + x + pad];
      if (id >= 0) {
        var c = rects[id].fill, b = (y * ow + x) * 4;
        px8[b] = c[0]; px8[b + 1] = c[1]; px8[b + 2] = c[2]; px8[b + 3] = c[3];
      }
    }
    return img;
  }

  // Couleurs : les jetons du thème, lus dans le CSS (le thème clair ou sombre suit).
  var probe = null;
  function color(token) {
    if (!probe) { probe = document.createElement("i"); probe.style.display = "none"; document.body.appendChild(probe); }
    probe.style.color = "var(--" + token + ")";
    var m = getComputedStyle(probe).color.match(/[\d.]+/g) || [0, 0, 0];
    return [+m[0], +m[1], +m[2], m[3] === undefined ? 255 : Math.round(+m[3] * 255)];
  }
  var STATE = ["tile", "sage", "gold", "orange", "rose"]; // rien · à faire · moyenne · haute · urgent

  function draw(canvas, W, H, squares, opts, labels) {
    var scale = window.devicePixelRatio || 1;
    canvas.width = Math.ceil(W * scale); canvas.height = Math.ceil(H * scale);
    canvas.style.width = W + "px"; canvas.style.height = H + "px";
    var ctx = canvas.getContext("2d");
    ctx.putImageData(render(ctx, W, H, squares, opts, scale), 0, 0);
    if (labels) {
      ctx.save(); ctx.scale(scale, scale);
      ctx.font = "11px 'Geist Mono', monospace"; ctx.textBaseline = "top";
      var sub = color("sub"), text = color("sub2");
      labels.forEach(function (l) {
        var c = l.strong ? text : sub;
        ctx.fillStyle = "rgb(" + c[0] + "," + c[1] + "," + c[2] + ")";
        ctx.fillText(l.text, l.x, l.y, l.max);
      });
      ctx.restore();
    }
  }

  // Carte : îles disposées en lignes, cases de 18 pt espacées de 4 (elles fusionnent),
  // îles espacées de 44 (elles restent séparées).
  function mapScene(canvas, data) {
    var W = Math.max(280, Math.floor(canvas.parentElement.clientWidth));
    var T = 18, G = 4, IG = 44, LH = 18, x = 0, y = 0, rowH = 0;
    var squares = [], labels = [], hits = [];
    (data.islands || []).forEach(function (isl, gi) {
      var n = isl.tiles.length, cols = Math.min(Math.max(Math.ceil(Math.sqrt(n * 1.6)), 1), 10);
      var rows = Math.ceil(n / cols), iw = cols * T + (cols - 1) * G, ih = rows * T + (rows - 1) * G;
      var bw = Math.max(iw, Math.min(isl.name.length * 6.6, 150));
      if (x > 0 && x + bw > W) { x = 0; y += rowH + IG; rowH = 0; }
      isl.tiles.forEach(function (t, i) {
        var tx = x + (i % cols) * (T + G), ty = y + LH + Math.floor(i / cols) * (T + G);
        squares.push({ x: tx, y: ty, w: T, h: T, fill: color(STATE[t.s] || "tile"), group: gi });
        hits.push({ x: tx, y: ty, w: T, h: T, href: t.href, label: t.label });
      });
      labels.push({ text: isl.name, x: x, y: y, max: bw, strong: isl.tiles.some(function (t) { return t.s >= 4; }) });
      x += bw + IG; rowH = Math.max(rowH, ih + LH);
    });
    var H = y + rowH + 14;
    draw(canvas, W, H, squares, { k: 10, blend: 8, shadow: { dx: 0, dy: 8, color: color("shadow"), level: 0.25 } }, labels);
    canvas.onmousemove = function (e) {
      var r = canvas.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      var h = hits.find(function (t) { return px >= t.x && px < t.x + t.w && py >= t.y && py < t.y + t.h; });
      canvas.style.cursor = h ? "pointer" : "default";
      canvas.title = h ? h.label : "";
    };
    canvas.onclick = function (e) {
      var r = canvas.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      var h = hits.find(function (t) { return px >= t.x && px < t.x + t.w && py >= t.y && py < t.y + t.h; });
      if (h && h.href) location.href = h.href;
    };
  }

  // Jauge : avant (toute la largeur) = ce qui reste (pierre) + ce que l'action corrige
  // (couleur de l'urgence), deux formes qui se touchent : un seul bloc, passage tramé.
  function gaugeScene(canvas, data) {
    var W = Math.max(120, Math.floor(canvas.parentElement.clientWidth)), H = 10;
    var before = Math.max(data.before, 1), fixW = Math.max(Math.round(W * data.fixes / before), data.fixes ? 6 : 0);
    fixW = Math.min(fixW, W);
    var sq = [];
    if (fixW > 0) sq.push({ x: 0, y: 0, w: fixW, h: H, fill: color(STATE[data.s] || "sage"), group: 0 });
    if (W - fixW > 0) sq.push({ x: fixW, y: 0, w: W - fixW, h: H, fill: color("stone"), group: 0 });
    draw(canvas, W, H, sq, { k: 6, blend: 30 });
  }

  // Frise des jours : une colonne par jour, les traitées montent (vert), les nouvelles
  // descendent (couleur de la plus grave). Les deux colonnes d'un jour se touchent sur la ligne
  // de base et fusionnent par la trame ; deux jours restent séparés. Comme atlas::strip, un
  // liseré de 3 px sous la colonne survolée (texte) ou choisie (outremer).
  function friezeScene(canvas, data) {
    var W = Math.max(240, Math.floor(canvas.parentElement.clientWidth));
    var UP = 76, DOWN = 52, base = UP, H = UP + DOWN + 30, n = Math.max(data.days.length, 1);
    var slot = W / n, col = Math.round(Math.min(Math.max(slot * 0.58, 4), 20));
    var top = 1;
    data.days.forEach(function (d) { top = Math.max(top, d.res, d.new); });
    var green = color("green"), tile = color("tile"), squares = [], hits = [];
    data.days.forEach(function (d, i) {
      var x = Math.round(i * slot + (slot - col) / 2);
      var hr = d.res ? Math.max(Math.round(UP * d.res / top), 6) : 0;
      var hn = d.new ? Math.max(Math.round(DOWN * d.new / top), 6) : 0;
      if (hr) squares.push({ x: x, y: base - hr, w: col, h: hr, fill: green, group: i });
      if (hn) squares.push({ x: x, y: base, w: col, h: hn, fill: color(d.c || "stone"), group: i });
      if (!hr && !hn) squares.push({ x: x, y: base - 1, w: col, h: 2, fill: tile, group: i });
      hits.push({ x: Math.round(i * slot), w: Math.ceil(slot), cx: x, d: d });
    });
    var scale = window.devicePixelRatio || 1;
    canvas.width = Math.ceil(W * scale); canvas.height = Math.ceil(H * scale);
    canvas.style.width = W + "px"; canvas.style.height = H + "px";
    var ctx = canvas.getContext("2d");
    var img = render(ctx, W, H, squares, { k: Math.min(Math.max((slot - col) * 0.9, 6), 14), blend: 12 }, scale);
    var rgb = function (c) { return "rgb(" + c[0] + "," + c[1] + "," + c[2] + ")"; };
    var sub = rgb(color("sub")), text = rgb(color("text")), primary = rgb(color("primary"));
    function paint(hover) {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.putImageData(img, 0, 0);
      ctx.scale(scale, scale);
      hits.forEach(function (h) {
        if (!h.d.on && h !== hover) return;
        ctx.fillStyle = h.d.on ? primary : text;
        ctx.fillRect(h.cx, base + DOWN + 5, col, 3);
      });
      ctx.font = "11px 'Geist Mono', monospace"; ctx.textBaseline = "top"; ctx.fillStyle = sub;
      ctx.textAlign = "left"; ctx.fillText(data.first || "", 0, base + DOWN + 14);
      ctx.textAlign = "right"; ctx.fillText(data.last || "", W, base + DOWN + 14);
    }
    paint(null);
    function at(e) {
      var r = canvas.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      if (py < 0 || py > base + DOWN + 10) return null;
      return hits.find(function (h) { return px >= h.x && px < h.x + h.w; }) || null;
    }
    var cur = null;
    canvas.onmousemove = function (e) {
      var h = at(e);
      if (h === cur) return;
      cur = h; paint(h);
      canvas.style.cursor = h ? "pointer" : "default";
      canvas.title = h ? h.d.tip : "";
    };
    canvas.onmouseleave = function () { cur = null; paint(null); canvas.title = ""; };
    canvas.onclick = function (e) { var h = at(e); if (h && h.d.href) location.href = h.d.href; };
  }

  function renderAll(root) {
    (root || document).querySelectorAll("canvas[data-meta]").forEach(function (c) {
      var d;
      try { d = JSON.parse(c.getAttribute("data-meta")); } catch (e) { return; }
      if (d.kind === "map") mapScene(c, d); else if (d.kind === "gauge") gaugeScene(c, d);
      else if (d.kind === "frieze") friezeScene(c, d);
    });
  }

  var t = null;
  function soon() { clearTimeout(t); t = setTimeout(function () { renderAll(); }, 120); }
  window.addEventListener("resize", soon);
  document.addEventListener("DOMContentLoaded", function () { renderAll(); });
  document.addEventListener("htmx:afterSettle", function (e) { renderAll(e.target); });
  document.addEventListener("argonis:theme", function () { renderAll(); });
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { renderAll(); });
  window.ArgonisMeta = { render: render, atkinson: atkinson };
})();
