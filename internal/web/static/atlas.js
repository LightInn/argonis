// Atlas Nuit (design.md, à la racine du dépôt) : la matière du dashboard.
//
// Tout l'écran partage une grille unique, GRAIN = 1 px CSS : chaque dessin est calculé à la
// taille CSS de son canvas, un pixel de trame par pixel CSS, puis agrandi au plus proche sur
// les écrans denses. Rien n'est lissé.
//
//   - atkLevels : diffusion d'erreur Atkinson à N teintes (6/8 de l'erreur, les extrêmes restent purs) ;
//   - agrad, bands, dshadow : dégradé tramé, bandes en aplat, halo tramé ;
//   - metaSquares : des rectangles aux angles vifs qui fusionnent par un pont quand ils sont
//     d'un même groupe (union lisse des SDF, fermeture morphologique, front de Tchebychev) ;
//   - les graphiques angulaires (carte, anneau carré, relief en marches, ligne à 45°, gaufre
//     fusionnée, barres fusionnées, jauge en paliers, chemin d'exposition, vie d'une faille) ;
//   - nightScene : le pré de nuit en pixel art, dont chaque élément dit un état réel.
//
// Le serveur décrit chaque graphique dans data-meta (JSON, champ kind). Chaque graphique a son
// alternative texte dans la page (aria-label et tableau ou phrase) : les canvas sont décor.
(function () {
  "use strict";

  var GRAIN = 1;
  var reduceQ = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };
  function sober() { return document.documentElement.getAttribute("data-sober") === "1"; }
  function still() { return reduceQ.matches || sober() || document.documentElement.getAttribute("data-still") === "1"; }

  // ---------------------------------------------------------------- couleurs
  function hex(h) {
    h = h.replace("#", "");
    return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16), 255];
  }
  var probe = null, tokenCache = {};
  function tok(name) {
    if (tokenCache[name]) return tokenCache[name];
    if (!probe) { probe = document.createElement("i"); probe.style.display = "none"; document.body.appendChild(probe); }
    probe.style.color = "var(--" + name + ")";
    var m = getComputedStyle(probe).color.match(/[\d.]+/g) || [0, 0, 0];
    return (tokenCache[name] = [+m[0], +m[1], +m[2], m[3] === undefined ? 255 : Math.round(+m[3] * 255)]);
  }
  function mix(a, b, t) {
    return [Math.round(a[0] + (b[0] - a[0]) * t), Math.round(a[1] + (b[1] - a[1]) * t), Math.round(a[2] + (b[2] - a[2]) * t), 255];
  }
  function css(c) { return "rgb(" + c[0] + "," + c[1] + "," + c[2] + ")"; }
  function interp(stops, t) {
    t = Math.min(Math.max(t, 0), 1) * (stops.length - 1);
    var i = Math.min(Math.floor(t), stops.length - 2);
    return mix(stops[i], stops[i + 1], t - i);
  }
  // Rampe des gravités. Les cases de la carte prennent la version éteinte : le rouge critique
  // y reste la seule couleur vive.
  var SEV = ["rang", "basse", "moy", "haute", "crit"];
  function sevColor(i) { return tok(SEV[i] || "rang"); }
  function cellColor(i) { return tok("m-" + (SEV[i] || "rang")); }

  // ---------------------------------------------------------------- surface au grain
  // Un canvas dont la grille de dessin est le pixel CSS : on écrit dans une ImageData de
  // W × H, puis on la pose agrandie au plus proche. Le texte se dessine ensuite en coordonnées CSS.
  function surface(canvas, W, H) {
    W = Math.max(1, Math.round(W)); H = Math.max(1, Math.round(H));
    var dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(W * dpr); canvas.height = Math.round(H * dpr);
    canvas.style.width = W + "px"; canvas.style.height = H + "px";
    var ctx = canvas.getContext("2d");
    var img = new ImageData(W, H), d = img.data;
    var s = {
      W: W, H: H, dpr: dpr, ctx: ctx, img: img, canvas: canvas,
      px: function (x, y, c) {
        if (x < 0 || y < 0 || x >= W || y >= H) return;
        var i = ((y | 0) * W + (x | 0)) * 4;
        d[i] = c[0]; d[i + 1] = c[1]; d[i + 2] = c[2]; d[i + 3] = c[3] === undefined ? 255 : c[3];
      },
      rect: function (x, y, w, h, c) {
        var x0 = Math.max(0, Math.round(x)), y0 = Math.max(0, Math.round(y));
        var x1 = Math.min(W, Math.round(x + w)), y1 = Math.min(H, Math.round(y + h));
        for (var yy = y0; yy < y1; yy++) for (var xx = x0; xx < x1; xx++) {
          var i = (yy * W + xx) * 4;
          d[i] = c[0]; d[i + 1] = c[1]; d[i + 2] = c[2]; d[i + 3] = c[3] === undefined ? 255 : c[3];
        }
      },
      flush: function (mask) {
        var off = document.createElement("canvas"); off.width = W; off.height = H;
        var o = off.getContext("2d");
        if (mask) {
          var m = new ImageData(W, H), md = m.data;
          for (var i = 0; i < W * H; i++) if (mask[i]) { md[i * 4] = d[i * 4]; md[i * 4 + 1] = d[i * 4 + 1]; md[i * 4 + 2] = d[i * 4 + 2]; md[i * 4 + 3] = d[i * 4 + 3]; }
          o.putImageData(m, 0, 0);
        } else o.putImageData(img, 0, 0);
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.imageSmoothingEnabled = false;
        ctx.drawImage(off, 0, 0, W * dpr, H * dpr);
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        if (s.after) s.after(ctx);
      }
    };
    return s;
  }

  // ---------------------------------------------------------------- trames
  // Diffusion d'erreur Atkinson à n + 1 teintes. fn(x, y) → 0..1, ou une valeur négative
  // (ou NaN) pour « hors de la forme » : la case reste vide (255) et ne reçoit pas d'erreur.
  function atkLevels(W, H, fn, n) {
    var EW = W + 4, err = new Float32Array(EW * (H + 3)), L = new Uint8Array(W * H);
    for (var y = 0; y < H; y++) for (var x = 0; x < W; x++) {
      var f = fn(x, y);
      if (!(f >= 0)) { L[y * W + x] = 255; continue; }
      var e = y * EW + x + 1, v = Math.min(f, 1) * n + err[e];
      var q = Math.min(Math.max(Math.round(v), 0), n);
      L[y * W + x] = q;
      var r = (v - q) / 8;
      err[e + 1] += r; err[e + 2] += r;
      err[e + EW - 1] += r; err[e + EW] += r; err[e + EW + 1] += r;
      err[e + 2 * EW] += r;
    }
    return L;
  }
  // Trame d'une densité (1 bit) : la même diffusion, deux niveaux.
  function atkMask(W, H, fn) {
    var L = atkLevels(W, H, fn, 1), m = new Uint8Array(W * H);
    for (var i = 0; i < W * H; i++) m[i] = L[i] === 1 ? 1 : 0;
    return m;
  }

  // Dégradé tramé multi-teintes dans un rectangle de la surface. opt.fn(u, v) → t (u, v en 0..1)
  // remplace le dégradé linéaire d'angle opt.angle (degrés). opt.mask(x, y) → false : case vide.
  function agrad(s, x0, y0, w, h, stops, opt) {
    opt = opt || {};
    var a = (opt.angle || 0) * Math.PI / 180, ca = Math.cos(a), sa = Math.sin(a);
    var span = Math.abs(ca) * w + Math.abs(sa) * h || 1;
    var fn = opt.fn ? function (x, y) { return opt.fn(x / Math.max(w - 1, 1), y / Math.max(h - 1, 1)); }
      : function (x, y) {
        var p = (x - w / 2) * ca + (y - h / 2) * sa;
        return p / span + 0.5;
      };
    var g = opt.mask ? function (x, y) { return opt.mask(x, y) ? fn(x, y) : -1; } : fn;
    var L = atkLevels(Math.round(w), Math.round(h), g, stops.length - 1);
    var W = Math.round(w);
    for (var i = 0; i < L.length; i++) if (L[i] !== 255) s.px(x0 + (i % W), y0 + Math.floor(i / W), stops[L[i]]);
  }

  // Bandes en aplat : les grands fonds, où une trame ferait du bruit.
  function bands(s, x, y, w, h, stops, n, ease) {
    ease = ease || function (t) { return t; };
    for (var i = 0; i < n; i++) {
      var y0 = Math.round(h * i / n), y1 = Math.round(h * (i + 1) / n);
      s.rect(x, y + y0, w, y1 - y0, interp(stops, ease((i + 0.5) / n)));
    }
  }

  // Halo tramé autour d'un rectangle (lumière d'une lanterne, d'une critique) : distance de
  // Tchebychev, donc un halo carré ; coupé à l'intérieur de la forme qui l'émet.
  function dshadow(s, r, color, o) {
    var spread = o.spread || 22, strength = o.strength || 0.7, gamma = o.gamma || 1.6;
    var bx = Math.floor(r.x - spread), by = Math.floor(r.y - spread), bw = Math.ceil(r.w + 2 * spread), bh = Math.ceil(r.h + 2 * spread);
    var m = atkMask(bw, bh, function (x, y) {
      var px = bx + x + 0.5, py = by + y + 0.5;
      var dx = Math.max(r.x - px, 0, px - r.x - r.w), dy = Math.max(r.y - py, 0, py - r.y - r.h);
      var d = Math.max(dx, dy) * 0.7 + Math.hypot(dx, dy) * 0.3;
      if (d <= 0) return -1;
      if (d >= spread) return 0;
      return strength * Math.pow(1 - d / spread, gamma) * (o.seed ? 0.92 + 0.16 * hash(x * 7 + y * 13 + o.seed) : 1);
    });
    for (var i = 0; i < m.length; i++) if (m[i]) s.px(bx + (i % bw), by + Math.floor(i / bw), color);
  }

  function hash(n) { var x = Math.sin(n * 12.9898) * 43758.5453; return x - Math.floor(x); }
  function rng(seed) { var a = seed >>> 0 || 1; return function () { a = (a * 1664525 + 1013904223) >>> 0; return a / 4294967296; }; }

  // ---------------------------------------------------------------- métacarrés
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
  function cheb(r, px, py) {
    return Math.max(Math.abs(px - r.x - r.w / 2) - r.w / 2, Math.abs(py - r.y - r.h / 2) - r.h / 2);
  }

  // rects : [{x, y, w, h, fill: [r, g, b], g: groupe}] en pixels de la surface.
  // Renvoie owner : pour chaque pixel, l'indice du rectangle qui le colore (-1 : vide).
  // Chaque groupe se calcule dans sa seule boîte : c'est ce qui garde le rendu rapide.
  function metaSquares(W, H, rects, o) {
    o = o || {};
    var k = o.k === undefined ? 28 : o.k, close = o.close === undefined ? k / 2 : o.close, blend = o.blend === undefined ? 18 : o.blend, soft = !!o.soft;
    var owner = new Int32Array(W * H).fill(-1);
    rects.forEach(function (q) { q.key = q.fill.join(","); });
    var groups = {};
    rects.forEach(function (q, i) { (groups[q.g] = groups[q.g] || []).push(i); });
    var c2 = close * close;
    Object.keys(groups).forEach(function (gk) {
      var idx = groups[gk];
      var bx0 = Infinity, by0 = Infinity, bx1 = -Infinity, by1 = -Infinity;
      idx.forEach(function (i) {
        var q = rects[i];
        bx0 = Math.min(bx0, q.x - k); by0 = Math.min(by0, q.y - k);
        bx1 = Math.max(bx1, q.x + q.w + k); by1 = Math.max(by1, q.y + q.h + k);
      });
      var gx = Math.max(0, Math.floor(bx0)), gy = Math.max(0, Math.floor(by0));
      var lw = Math.min(Math.ceil(bx1) + 1, W) - gx, lh = Math.min(Math.ceil(by1) + 1, H) - gy;
      if (lw <= 0 || lh <= 0) return;
      var ln = lw * lh;
      var dist = new Float32Array(ln).fill(1e9), raw = new Float32Array(ln).fill(1e9), arg = new Int32Array(ln).fill(-1),
        raw2 = new Float32Array(ln).fill(1e9), arg2 = new Int32Array(ln).fill(-1);
      var kk = Math.max(k, 1e-3);
      // 1. union lisse des distances signées
      idx.forEach(function (i) {
        var q = rects[i], hw = q.w / 2, hh = q.h / 2, cx = q.x + hw, cy = q.y + hh;
        var x0 = Math.max(Math.floor(q.x - k), gx), x1 = Math.min(Math.ceil(q.x + q.w + k), gx + lw - 1);
        var y0 = Math.max(Math.floor(q.y - k), gy), y1 = Math.min(Math.ceil(q.y + q.h + k), gy + lh - 1);
        for (var y = y0; y <= y1; y++) for (var x = x0; x <= x1; x++) {
          var qx = Math.abs(x + 0.5 - cx) - hw, qy = Math.abs(y + 0.5 - cy) - hh;
          var d = Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0);
          var j = (y - gy) * lw + (x - gx), a = dist[j];
          var hk = Math.max(kk - Math.abs(a - d), 0) / kk;
          dist[j] = Math.min(a, d) - hk * hk * kk * 0.25;
          if (d < raw[j]) {
            if (arg[j] >= 0 && rects[arg[j]].key !== q.key) { raw2[j] = raw[j]; arg2[j] = arg[j]; }
            else if (arg2[j] >= 0 && rects[arg2[j]].key === q.key) { raw2[j] = 1e9; arg2[j] = -1; }
            raw[j] = d; arg[j] = i;
          } else if (rects[arg[j]].key !== q.key && d < raw2[j]) { raw2[j] = d; arg2[j] = i; }
        }
      });
      var inU = new Uint8Array(ln);
      for (var j = 0; j < ln; j++) inU[j] = raw[j] <= 0 ? 1 : 0;
      var filled = new Uint8Array(ln);
      if (k > 0 && idx.length > 1) {
        // 2. angles saillants gardés : seul le creux entre deux formes est comblé
        var d1 = edt(inU, lw, lh), far = new Uint8Array(ln);
        for (j = 0; j < ln; j++) far[j] = d1[j] >= c2 ? 1 : 0;
        var d2 = edt(far, lw, lh);
        // 3. densité du pont
        var dens = new Float32Array(ln).fill(-1);
        for (j = 0; j < ln; j++) {
          if (arg[j] < 0 || inU[j] || dist[j] > 0 || d2[j] < c2) continue;
          var dep = Math.min(-dist[j] / (kk * 0.25), 1);
          var near = 1 - raw[j] / (raw[j] - dist[j] + 1e-6);
          dens[j] = dep * 0.45 + near * 0.55;
        }
        var on;
        if (soft) on = atkMask(lw, lh, function (x, y) { return dens[y * lw + x]; });
        else { on = new Uint8Array(ln); for (j = 0; j < ln; j++) on[j] = dens[j] >= 0.5 ? 1 : 0; }
        for (j = 0; j < ln; j++) filled[j] = inU[j] || on[j];
      } else for (j = 0; j < ln; j++) filled[j] = inU[j];
      // 4. passage de couleur à couleur : front droit, parallèle aux bords
      var t = new Float32Array(ln).fill(-1);
      if (blend > 0) for (j = 0; j < ln; j++) {
        if (!filled[j] || arg2[j] < 0 || raw2[j] >= 1e8) continue;
        var px = gx + (j % lw) + 0.5, py = gy + Math.floor(j / lw) + 0.5;
        var A = rects[arg[j]], B = rects[arg2[j]];
        var gapX = Math.max(B.x - (A.x + A.w), A.x - (B.x + B.w)), gapY = Math.max(B.y - (A.y + A.h), A.y - (B.y + B.h));
        var gg = Math.max(gapX, gapY, 0);
        var p = 0.5 + (cheb(A, px, py) - cheb(B, px, py)) / (2 * Math.max(blend, gg));
        if (p > 0) t[j] = Math.min(p, 1);
      }
      var swap;
      if (soft) swap = atkMask(lw, lh, function (x, y) { return t[y * lw + x]; });
      else { swap = new Uint8Array(ln); for (j = 0; j < ln; j++) swap[j] = t[j] >= 0.5 ? 1 : 0; }
      for (j = 0; j < ln; j++) if (filled[j]) owner[(gy + Math.floor(j / lw)) * W + gx + (j % lw)] = swap[j] ? arg2[j] : arg[j];
    });
    return owner;
  }
  function paintOwner(s, owner, rects) {
    for (var i = 0; i < owner.length; i++) if (owner[i] >= 0) s.px(i % s.W, Math.floor(i / s.W), rects[owner[i]].fill);
  }

  // ---------------------------------------------------------------- apparition
  // Une donnée qui arrive se densifie en cinq paliers de trame, sans fondu d'opacité.
  var PALIERS = [0.15, 0.35, 0.55, 0.75, 1];
  var shown = typeof WeakSet === "function" ? new WeakSet() : null;
  function appear(s) {
    if (still() || !shown || shown.has(s.canvas)) { s.flush(); if (shown) shown.add(s.canvas); return; }
    shown.add(s.canvas);
    var i = 0;
    (function step() {
      var d = PALIERS[i];
      if (d >= 1) { s.flush(); return; }
      s.flush(atkMask(s.W, s.H, function () { return d; }));
      i++;
      setTimeout(step, 80);
    })();
  }

  function label(ctx, text, x, y, o) {
    o = o || {};
    ctx.font = (o.size || 11) + "px 'Geist Mono', ui-monospace, monospace";
    ctx.textBaseline = o.base || "top";
    ctx.textAlign = o.align || "left";
    ctx.fillStyle = css(tok(o.c || "t3"));
    ctx.fillText(text, Math.round(x), Math.round(y), o.max);
  }
  function fr(n, d) { return (+n).toFixed(d === undefined ? 0 : d).replace(".", ","); }
  function widthOf(c, min) {
    var p = c.parentElement, cs = getComputedStyle(p);
    return Math.max(min || 120, Math.floor(p.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)));
  }
  function hits(canvas, list, onTip) {
    function at(e) {
      var r = canvas.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
      for (var i = 0; i < list.length; i++) { var t = list[i]; if (px >= t.x && px < t.x + t.w && py >= t.y && py < t.y + t.h) return t; }
      return null;
    }
    var cur = null;
    canvas.onmousemove = function (e) {
      var h = at(e);
      canvas.style.cursor = h && h.href ? "pointer" : "default";
      canvas.title = h ? h.label || "" : "";
      if (h !== cur) { cur = h; if (onTip) onTip(h); }
    };
    canvas.onmouseleave = function () { cur = null; if (onTip) onTip(null); };
    canvas.onclick = function (e) { var h = at(e); if (h && h.href) location.href = h.href; };
  }

  // ---------------------------------------------------------------- graphiques
  var K = {};

  // Carte des cibles : une île par projet, une case par cible. Les cases d'une île
  // fusionnent (même projet), deux îles ne se touchent jamais. Elle bouge pour qu'on voie la
  // matière : à l'arrivée, les cases de chaque île se rejoignent ; au survol, une case se lève et
  // son pont tramé s'étire ; au repos, de temps en temps, une case s'écarte et revient. Rien ne
  // bouge sous prefers-reduced-motion ni en mode sobre.
  K.map = function (canvas, data) {
    var W = widthOf(canvas, 280);
    var T = data.tile || 18, G = 6, IG = 40, LH = 20, x = 0, y = 0, rowH = 0;
    var rects = [], labels = [], list = [], centers = [];
    (data.islands || []).forEach(function (isl, gi) {
      var n = isl.tiles.length, cols = Math.min(Math.max(Math.ceil(Math.sqrt(n * 1.8)), 1), Math.max(1, Math.floor((W + G) / (T + G))));
      var rows = Math.ceil(n / cols), iw = cols * T + (cols - 1) * G, ih = rows * T + (rows - 1) * G;
      var bw = Math.max(iw, Math.min(isl.name.length * 6.7, 160));
      if (x > 0 && x + bw > W) { x = 0; y += rowH + IG - LH / 2; rowH = 0; }
      centers[gi] = { x: x + iw / 2, y: y + LH + ih / 2 };
      isl.tiles.forEach(function (t, i) {
        var tx = x + (i % cols) * (T + G), ty = y + LH + Math.floor(i / cols) * (T + G);
        list.push({ x: tx, y: ty, w: T, h: T, href: t.href, label: t.label, i: rects.length });
        rects.push({ x: tx, y: ty, w: T, h: T, fill: cellColor(t.s), g: gi });
      });
      labels.push({ text: isl.name, x: x, y: y, max: bw, hot: isl.tiles.some(function (t) { return t.s >= 4; }) });
      x += bw + IG; rowH = Math.max(rowH, ih + LH);
    });
    var H = y + rowH + 8;
    var s = surface(canvas, W, H), d = s.img.data;
    s.after = function (ctx) { labels.forEach(function (l) { label(ctx, l.text, l.x, l.y, { max: l.max, c: l.hot ? "tx" : "t3" }); }); };
    var base = rects.map(function (r) { return { x: r.x, y: r.y }; });
    var mv = rects.map(function () { return { x: 0, y: 0, vx: 0, vy: 0, tx: 0, ty: 0 }; });
    function render() {
      rects.forEach(function (r, i) { r.x = base[i].x + Math.round(mv[i].x); r.y = base[i].y + Math.round(mv[i].y); });
      d.fill(0);
      paintOwner(s, metaSquares(s.W, s.H, rects, { k: 18, close: 9, blend: 10, soft: true }), rects);
      s.flush();
    }
    // ressort amorti, rendu à 16 images par seconde : la trame avance par paliers, comme le reste
    var timer = null;
    function tick() {
      var moving = false;
      mv.forEach(function (m) {
        m.vx = m.vx * 0.72 + (m.tx - m.x) * 0.22; m.vy = m.vy * 0.72 + (m.ty - m.y) * 0.22;
        m.x += m.vx; m.y += m.vy;
        if (Math.abs(m.tx - m.x) + Math.abs(m.vx) + Math.abs(m.ty - m.y) + Math.abs(m.vy) < 0.1) { m.x = m.tx; m.y = m.ty; m.vx = m.vy = 0; }
        else moving = true;
      });
      render();
      timer = moving ? setTimeout(tick, 60) : null;
    }
    function kick() { if (!timer) timer = setTimeout(tick, 60); }
    if (canvas._idle) clearInterval(canvas._idle);
    var calm = still(), first = !shown || !shown.has(canvas);
    if (shown) shown.add(canvas);
    if (!calm && first) {
      // arrivée : chaque île part écartée de son centre et se referme
      rects.forEach(function (r, i) {
        var c = centers[r.g];
        mv[i].x = (r.x + T / 2 - c.x) * 0.7; mv[i].y = (r.y + T / 2 - c.y) * 0.7 + 6;
      });
      render(); kick();
    } else render();
    if (calm) { hits(canvas, list); return; }
    var lifted = null;
    hits(canvas, list, function (h) {
      if (lifted !== null) { mv[lifted].tx = 0; mv[lifted].ty = 0; }
      lifted = h ? h.i : null;
      if (lifted !== null) { mv[lifted].ty = -4; }
      kick();
    });
    canvas._idle = setInterval(function () {
      if (!canvas.isConnected) { clearInterval(canvas._idle); return; }
      if (still() || document.hidden || lifted !== null || !rects.length) return;
      var i = Math.floor(Math.random() * rects.length), r = rects[i], c = centers[r.g];
      var dx = base[i].x + T / 2 - c.x, dy = base[i].y + T / 2 - c.y, n = Math.hypot(dx, dy) || 1;
      mv[i].tx = Math.round(dx / n * 7); mv[i].ty = Math.round(dy / n * 7) || -5;
      kick();
      setTimeout(function () { mv[i].tx = 0; mv[i].ty = 0; kick(); }, 900);
    }, 4200);
  };

  // Anneau carré : les parts suivent le périmètre d'un carré depuis le coin haut-gauche,
  // de la plus grave à la moins grave, dans le sens horaire. Chaque pixel de l'anneau prend
  // sa position sur le périmètre (les coins sont partagés en diagonale : aucune part ne
  // déborde sur sa voisine) ; là où deux gravités se touchent, la trame Atkinson les mélange
  // sur blend pixels, comme les barres fusionnées.
  K.ring = function (canvas, data) {
    var size = Math.min(data.size || 168, widthOf(canvas, 120)), th = data.thick || 14;
    var s = surface(canvas, size, size);
    var parts = (data.parts || []).filter(function (p) { return p.v > 0; });
    var total = parts.reduce(function (a, p) { return a + p.v; }, 0);
    var side = size - th, P = 4 * side, h = th / 2;
    // position (0..P) d'un pixel de l'anneau sur la ligne médiane, -1 hors de l'anneau
    function along(x, y) {
      var px = x + 0.5, py = y + 0.5;
      if (px > th && px < size - th && py > th && py < size - th) return -1;
      var cx = Math.min(Math.max(px - h, 0), side), cy = Math.min(Math.max(py - h, 0), side);
      var dT = py, dR = size - px, dB = size - py, dL = px, m = Math.min(dT, dR, dB, dL);
      if (m === dT && dL > dT) return cx;
      if (m === dR) return side + cy;
      if (m === dB) return 2 * side + (side - cx);
      if (m === dL) return 3 * side + (side - cy);
      return cx;
    }
    if (!total) {
      for (var y = 0; y < size; y++) for (var x = 0; x < size; x++) if (along(x, y) >= 0) s.px(x, y, tok("track"));
    } else {
      // bornes des parts et largeur de chaque passage (jamais plus du tiers de la plus petite)
      var ends = [], a = 0;
      parts.forEach(function (p) { a += p.v / total * P; ends.push(a); });
      var blend = data.blend || 18, cols = parts.map(function (p) { return sevColor(p.c); });
      var widths = ends.slice(0, -1).map(function (e, i) {
        var lenA = e - (i ? ends[i - 1] : 0), lenB = ends[i + 1] - e;
        return Math.max(2, Math.min(blend, lenA / 3 * 2, lenB / 3 * 2));
      });
      // niveau continu : i à l'intérieur de la part i, rampe linéaire autour de chaque borne
      var L = atkLevels(size, size, function (x, y) {
        var t = along(x, y);
        if (t < 0) return -1;
        var i = 0;
        while (i < ends.length - 1 && t >= ends[i]) i++;
        var lv = i;
        if (i < widths.length && t > ends[i] - widths[i] / 2) lv = i + 0.5 + (t - ends[i]) / widths[i];
        else if (i > 0 && t < ends[i - 1] + widths[i - 1] / 2) lv = i - 0.5 + (t - ends[i - 1]) / widths[i - 1];
        return parts.length > 1 ? lv / (parts.length - 1) : 0;
      }, Math.max(parts.length - 1, 1));
      for (var j = 0; j < L.length; j++) if (L[j] !== 255) s.px(j % size, Math.floor(j / size), cols[Math.min(L[j], cols.length - 1)]);
    }
    s.after = function (ctx) {
      label(ctx, data.center || String(total), size / 2, size / 2 - 6, { size: 34, c: "tx", align: "center", base: "alphabetic" });
      label(ctx, data.caption || "", size / 2, size / 2 + 10, { c: "t3", align: "center", max: size - 2 * th - 12 });
    };
    appear(s);
  };

  // Relief en marches : une marche par demi-point de CVSS. Trait plein en haut, masse tramée
  // dessous, plus rouge quand c'est plus grave.
  K.relief = function (canvas, data) {
    var W = widthOf(canvas, 200), H = data.h || 132, base = H - 20;
    var bins = data.bins || [], n = bins.length || 20, top = Math.max.apply(null, bins.concat([1]));
    var s = surface(canvas, W, H), step = W / n;
    var ramp = [tok("m-basse"), tok("m-moy"), tok("m-haute"), tok("crit")];
    var ink = function (i) { var sc = (i + 0.5) / 2; return sc >= 9 ? sevColor(4) : sc >= 7 ? sevColor(3) : sc >= 4 ? sevColor(2) : sc > 0 ? sevColor(1) : tok("t3"); };
    var hs = bins.map(function (v) { return v ? Math.max(3, Math.round((base - 8) * v / top)) : 0; });
    // masse : densité qui baisse vers le bas, teinte selon la note
    var mask = atkMask(W, base, function (x, y) {
      var i = Math.min(n - 1, Math.floor(x / step)), h = hs[i];
      if (!h || y < base - h) return -1;
      return 0.78 - 0.55 * ((y - (base - h)) / Math.max(h, 1));
    });
    var tone = atkLevels(W, base, function (x) { return Math.min(1, (x / W) * 1.05); }, ramp.length - 1);
    for (var i = 0; i < W * base; i++) if (mask[i]) s.px(i % W, Math.floor(i / W), ramp[tone[i] === 255 ? 0 : tone[i]]);
    // trait du haut : horizontales et verticales seulement
    var line = tok("tx");
    var prev = base;
    for (var b = 0; b < n; b++) {
      var x0 = Math.round(b * step), x1 = Math.round((b + 1) * step), yy = base - hs[b];
      var c = hs[b] ? ink(b) : tok("line");
      s.rect(x0, Math.min(prev, yy), 1, Math.abs(prev - yy) + 1, hs[b] || prev < base ? line : tok("line"));
      s.rect(x0, yy, x1 - x0, 2, c);
      prev = yy;
    }
    s.rect(W - 1, prev, 1, base - prev, line);
    s.rect(0, base, W, 1, tok("line"));
    s.after = function (ctx) {
      [0, 4, 7, 9, 10].forEach(function (v) {
        var x = v / 10 * W;
        label(ctx, fr(v), Math.min(Math.max(x, 0), W), base + 6, { align: v === 0 ? "left" : v === 10 ? "right" : "center" });
      });
      if (data.peak) label(ctx, data.peak, W, 0, { align: "right", c: "t2" });
    };
    appear(s);
  };

  // Ligne à 45° : horizontales, verticales et diagonales à 45° ; points carrés, aire tramée.
  function angPts(pts) {
    var out = [pts[0]];
    for (var i = 1; i < pts.length; i++) {
      var x0 = pts[i - 1][0], y0 = pts[i - 1][1], x1 = pts[i][0], y1 = pts[i][1];
      var dx = x1 - x0, dy = y1 - y0, a = Math.min(Math.abs(dy), dx);
      if (dx - a > 0) out.push([x0 + dx - a, y0]);
      out.push([x1, y0 + Math.sign(dy) * a]);
      if (Math.abs(dy) > dx) out.push([x1, y1]);
    }
    return out;
  }
  K.line = function (canvas, data) {
    var W = widthOf(canvas, 200), H = data.h || 140, pad = 8, base = H - 22;
    var vals = data.values || [], s = surface(canvas, W, H);
    var known = vals.filter(function (v) { return v >= 0; });
    if (known.length < 2) { s.rect(0, base, W, 1, tok("line")); s.after = function (ctx) { label(ctx, data.empty || "pas encore assez de jours", 0, base - 18); }; s.flush(); return; }
    var lo = Math.min.apply(null, known), hi = Math.max.apply(null, known);
    if (hi === lo) { hi += 1; lo = Math.max(0, lo - 1); }
    var span = hi - lo;
    var n = vals.length, dxs = (W - 2 * pad) / Math.max(n - 1, 1);
    var raw = [];
    vals.forEach(function (v, i) { if (v >= 0) raw.push([Math.round(pad + i * dxs), Math.round(pad + (1 - (v - lo) / span) * (base - 2 * pad))]); });
    var pts = angPts(raw);
    // la hauteur de la ligne en chaque colonne
    var yAt = new Float32Array(W).fill(-1);
    for (var i = 1; i < pts.length; i++) {
      var a = pts[i - 1], b = pts[i];
      if (b[0] === a[0]) continue;
      for (var x = a[0]; x <= b[0]; x++) yAt[x] = a[1] + (b[1] - a[1]) * (x - a[0]) / (b[0] - a[0]);
    }
    var area = tok(data.tone || "blue");
    var m = atkMask(W, base, function (x, y) {
      var ly = yAt[x];
      if (ly < 0 || y <= ly + 1) return -1;
      return 0.5 * (1 - (y - ly) / Math.max(base - ly, 1)) + 0.04;
    });
    var dim = mix(area, tok("bg"), 0.45);
    for (i = 0; i < m.length; i++) if (m[i]) s.px(i % W, Math.floor(i / W), dim);
    // le trait : 2 px, en marches d'un pixel sur les diagonales
    for (i = 1; i < pts.length; i++) {
      var p = pts[i - 1], q = pts[i], steps = Math.max(Math.abs(q[0] - p[0]), Math.abs(q[1] - p[1]));
      for (var t = 0; t <= steps; t++) {
        var xx = Math.round(p[0] + (q[0] - p[0]) * t / Math.max(steps, 1)), yy = Math.round(p[1] + (q[1] - p[1]) * t / Math.max(steps, 1));
        s.rect(xx, yy, 2, 2, area);
      }
    }
    raw.forEach(function (r, i) { if (i === raw.length - 1 || i === 0) s.rect(r[0] - 2, r[1] - 2, 6, 6, tok("tx")); });
    s.rect(0, base, W, 1, tok("line"));
    var last = raw[raw.length - 1];
    s.after = function (ctx) {
      label(ctx, data.first || "", 0, base + 7);
      label(ctx, data.last || "", W, base + 7, { align: "right" });
      var right = last[0] > W - 60;
      label(ctx, String(known[known.length - 1]), right ? last[0] - 8 : last[0] + 8, Math.max(last[1] - 6, 0), { c: "tx", align: right ? "right" : "left" });
      if (!right || last[1] > 24) label(ctx, String(hi), 0, 0, { c: "t3" });
    };
    appear(s);
  };

  // Gaufre fusionnée : une case par faille ; les cases d'une même famille fusionnent, on lit
  // des masses, pas des points.
  K.waffle = function (canvas, data) {
    var W = widthOf(canvas, 240), C = data.cell || 8, G = 2, GG = 22, LH = 18;
    var cols = Math.max(4, Math.floor((W + G) / (C + G)));
    var rects = [], labels = [], y = 0, list = [];
    (data.groups || []).forEach(function (g, gi) {
      var cells = g.cells || [], perRow = cols;
      labels.push({ y: y, text: g.name, n: g.n });
      cells.forEach(function (c, i) {
        var x = (i % perRow) * (C + G), yy = y + LH + Math.floor(i / perRow) * (C + G);
        rects.push({ x: x, y: yy, w: C, h: C, fill: cellColor(c), g: gi });
      });
      var rows = Math.max(1, Math.ceil(cells.length / perRow)), h = LH + rows * (C + G) - G;
      list.push({ x: 0, y: y, w: W, h: h, href: g.href, label: g.name + " : " + g.n });
      y += h + GG;
    });
    var s = surface(canvas, W, Math.max(y - GG + 2, 20));
    paintOwner(s, metaSquares(s.W, s.H, rects, { k: 4, close: 2, blend: 0 }), rects);
    s.after = function (ctx) {
      labels.forEach(function (l) {
        label(ctx, l.text, 0, l.y + 2, { c: "t2" });
        label(ctx, String(l.n), W, l.y + 2, { c: "tx", align: "right" });
      });
    };
    appear(s);
    hits(canvas, list);
  };

  // Barres fusionnées : les gravités bout à bout ; là où deux gravités se touchent, la trame
  // les mélange (le seul pont doux d'une donnée au repos est ce passage de couleur).
  K.fused = function (canvas, data) {
    var W = widthOf(canvas, 60), H = data.h || 10;
    var parts = (data.parts || []).filter(function (p) { return p.v > 0; });
    var total = data.total || parts.reduce(function (a, p) { return a + p.v; }, 0);
    var s = surface(canvas, W, H);
    s.rect(0, 0, W, H, tok("track"));
    if (total) {
      var x = 0, rects = [];
      parts.forEach(function (p) {
        var w = Math.max(2, Math.round(p.v / total * W));
        rects.push({ x: x, y: 0, w: Math.min(w, W - x), h: H, fill: data.dim ? cellColor(p.c) : sevColor(p.c), g: 0 });
        x += w;
      });
      if (rects.length) {
        var owner = metaSquares(s.W, s.H, rects, { k: 0, blend: data.blend || 10, soft: true });
        paintOwner(s, owner, rects);
      }
    }
    appear(s);
  };

  // Jauge en paliers : 24 marches montantes. Atteintes : pleines. À venir : trame fantôme.
  K.steps = function (canvas, data) {
    var W = widthOf(canvas, 96), H = data.h || 28, n = data.n || 24, G = 2;
    var s = surface(canvas, W, H), sw = (W - (n - 1) * G) / n;
    var reached = Math.round(n * Math.min(Math.max(data.value || 0, 0), 1));
    if (data.value > 0 && reached === 0) reached = 1;
    var on = sevColor(data.c === undefined ? 1 : data.c), ghost = tok("rang");
    for (var i = 0; i < n; i++) {
      var x = Math.round(i * (sw + G)), w = Math.max(1, Math.round((i + 1) * (sw + G) - G) - x);
      var h = Math.round(H * (0.28 + 0.72 * (i + 1) / n));
      if (i < reached) s.rect(x, H - h, w, h, on);
      else {
        var m = atkMask(w, h, function () { return 0.28; });
        for (var j = 0; j < m.length; j++) if (m[j]) s.px(x + (j % w), H - h + Math.floor(j / w), ghost);
      }
    }
    appear(s);
  };

  // Progression : piste plate, partie faite en aplat, front tramé sur les derniers pixels.
  K.progress = function (canvas, data) {
    var W = widthOf(canvas, 80), H = data.h || 6, s = surface(canvas, W, H);
    s.rect(0, 0, W, H, tok("track"));
    var done = data.pct < 0 ? 0 : Math.round(W * Math.min(data.pct, 100) / 100), front = Math.min(18, done);
    var c = tok(data.tone || "blue");
    s.rect(0, 0, done - front, H, c);
    var m = atkMask(front, H, function (x) { return 1 - x / Math.max(front, 1) * 0.85; });
    for (var i = 0; i < m.length; i++) if (m[i]) s.px(done - front + (i % front), Math.floor(i / front), c);
    if (data.pct < 0) { // indéterminé : un bloc tramé qui avance d'un palier toutes les 160 ms
      var pos = 0, blk = Math.round(W / 5);
      var tick = function () {
        if (!canvas.isConnected) return;
        s.rect(0, 0, W, H, tok("track"));
        var mm = atkMask(blk, H, function (x) { return 1 - Math.abs(x / blk - 0.5) * 1.6; });
        for (var j = 0; j < mm.length; j++) if (mm[j]) s.px((pos + (j % blk)) % W, Math.floor(j / blk), c);
        s.flush(); pos = (pos + 8) % W;
        if (!still()) setTimeout(tick, 160);
      };
      tick();
      return;
    }
    s.flush();
  };

  // Barre de gravité : dégradé tramé de la rampe, repère net à la note.
  K.sevbar = function (canvas, data) {
    var W = widthOf(canvas, 120), H = 34, bh = 10, s = surface(canvas, W, H);
    var stops = [tok("m-basse"), tok("m-moy"), tok("m-haute"), tok("crit")];
    agrad(s, 0, 12, W, bh, stops, { angle: 0 });
    var x = Math.round(Math.min(Math.max(data.score || 0, 0), 10) / 10 * (W - 2));
    s.rect(x - 1, 4, 3, bh + 16, tok("tx"));
    s.after = function (ctx) {
      label(ctx, "0", 0, H - 10, { base: "top" });
      label(ctx, "10", W, H - 10, { align: "right" });
    };
    appear(s);
  };

  // Chemin d'exposition : de dehors jusqu'au code vulnérable, des blocs d'un même chemin qui
  // fusionnent ; la couleur passe du bleu (réseau) au rouge (la faille) par la trame.
  K.path = function (canvas, data) {
    var nodes = data.nodes || [], n = nodes.length;
    if (!n) return;
    var W = widthOf(canvas, 240), BH = 26, gap = 12, H = BH + 40;
    var bw = (W - (n - 1) * gap) / n, s = surface(canvas, W, H);
    var tone = [tok("s2"), mix(tok("blue"), tok("bg"), 0.45), mix(tok("haute"), tok("bg"), 0.35), tok("crit")];
    var rects = nodes.map(function (nd, i) {
      var c = nd.c === "crit" ? tone[3] : nd.c === "warn" ? tone[2] : nd.c === "net" ? tone[1] : tone[0];
      return { x: Math.round(i * (bw + gap)), y: 0, w: Math.round(bw), h: BH, fill: c, g: 0 };
    });
    paintOwner(s, metaSquares(s.W, s.H, rects, { k: 26, close: 13, blend: 16, soft: true }), rects);
    s.after = function (ctx) {
      nodes.forEach(function (nd, i) {
        var x = i * (bw + gap);
        label(ctx, nd.label, x + 8, 8, { c: nd.c === "crit" ? "on-crit" : "tx", max: bw - 14, size: 11 });
        label(ctx, nd.sub || "", x, BH + 10, { c: "t3", max: bw });
      });
    };
    appear(s);
  };

  // Vie d'une faille : une frise des étapes (annoncée → exposée → corrigée en amont →
  // installable → déployée), faites en aplat, la durée passée sur l'étape courante tramée.
  K.life = function (canvas, data) {
    var W = widthOf(canvas, 240), H = 52, s = surface(canvas, W, H), st = data.stages || [], n = st.length;
    var cw = W / Math.max(n, 1), cur = data.current;
    st.forEach(function (x, i) {
      var x0 = Math.round(i * cw), x1 = Math.round((i + 1) * cw) - 3;
      var c = i < cur ? tok("rang") : i === cur ? sevColor(data.c || 3) : tok("track");
      if (i === cur) {
        s.rect(x0, 14, Math.round((x1 - x0) * 0.4), 8, c);
        var w = x1 - x0 - Math.round((x1 - x0) * 0.4), xx = x0 + Math.round((x1 - x0) * 0.4);
        s.rect(xx, 14, w, 8, tok("track"));
        var m = atkMask(w, 8, function (u) { return 0.9 - u / w * 0.8; });
        for (var j = 0; j < m.length; j++) if (m[j]) s.px(xx + (j % w), 14 + Math.floor(j / w), c);
      } else s.rect(x0, 14, x1 - x0, 8, c);
    });
    s.after = function (ctx) {
      st.forEach(function (x, i) {
        label(ctx, x, i * cw, 30, { c: i === cur ? "tx" : "t3", max: cw - 6 });
      });
      if (data.since) label(ctx, data.since, 0, 0, { c: "t3" });
    };
    appear(s);
  };

  // Frise des jours de l'historique : une colonne par jour, les traitées montent (basse),
  // les nouvelles descendent (couleur de la plus grave) ; les deux colonnes d'un jour se
  // touchent sur la ligne de base et fusionnent ; deux jours restent séparés.
  K.frieze = function (canvas, data) {
    var W = widthOf(canvas, 240), UP = 70, DOWN = 48, base = UP, H = UP + DOWN + 30, n = Math.max(data.days.length, 1);
    var slot = W / n, col = Math.round(Math.min(Math.max(slot * 0.62, 4), 22));
    var top = 1;
    data.days.forEach(function (d) { top = Math.max(top, d.res, d.new); });
    var rects = [], list = [], map = { rose: 4, orange: 3, gold: 2, sage: 1, stone: 0 };
    data.days.forEach(function (d, i) {
      var x = Math.round(i * slot + (slot - col) / 2);
      var hr = d.res ? Math.max(Math.round(UP * d.res / top), 4) : 0;
      var hn = d.new ? Math.max(Math.round(DOWN * d.new / top), 4) : 0;
      if (hr) rects.push({ x: x, y: base - hr, w: col, h: hr, fill: sevColor(1), g: i });
      if (hn) rects.push({ x: x, y: base, w: col, h: hn, fill: cellColor(map[d.c] === undefined ? 0 : map[d.c]), g: i });
      if (!hr && !hn) rects.push({ x: x, y: base - 1, w: col, h: 2, fill: tok("rang"), g: i });
      list.push({ x: Math.round(i * slot), y: 0, w: Math.ceil(slot), h: base + DOWN + 10, cx: x, d: d, href: d.href, label: d.tip });
    });
    var s = surface(canvas, W, H);
    var owner = metaSquares(s.W, s.H, rects, { k: 0, blend: 10, soft: true });
    paintOwner(s, owner, rects);
    var hover = null;
    s.after = function (ctx) {
      list.forEach(function (h) {
        if (!h.d.on && h !== hover) return;
        ctx.fillStyle = css(tok(h.d.on ? "blue" : "tx"));
        ctx.fillRect(h.cx, base + DOWN + 5, col, 2);
      });
      label(ctx, data.first || "", 0, base + DOWN + 13);
      label(ctx, data.last || "", W, base + DOWN + 13, { align: "right" });
    };
    appear(s);
    hits(canvas, list, function (h) { hover = h; s.flush(); });
  };

  // Jauge d'une action (ancien nom) : la part des failles de ces cibles que le geste corrige.
  K.gauge = function (canvas, data) {
    K.steps(canvas, { value: data.before ? data.fixes / data.before : 0, c: data.s, h: 22 });
  };

  // ---------------------------------------------------------------- le pré de nuit
  // Grammaire : le ciel dit l'heure, chaque lanterne un geste urgent à faire, les lucioles
  // une collecte en cours, la brume un serveur muet (elle monte avec les jours de silence),
  // l'étoile filante une faille qui vient d'être éteinte. Rien n'est allumé sans état réel.
  var PAL = {
    dusk: { sky: ["#0B0F24", "#151a3a", "#251f45", "#3a2747", "#55324a"], hills: ["#1d1a33", "#141327", "#070A12"], rim: "#7a5266" },
    night: { sky: ["#04060D", "#070B17", "#0A1021", "#0E162B", "#131C36"], hills: ["#111a2e", "#0c1322", "#070A12"], rim: "#2c3a5e" },
    dawn: { sky: ["#090f22", "#132040", "#1f335a", "#344a70", "#56627e"], hills: ["#172238", "#10182a", "#070A12"], rim: "#5f7096" }
  };
  function palAt(hour) {
    function toRGB(p) { return { sky: p.sky.map(hex), hills: p.hills.map(hex), rim: hex(p.rim) }; }
    function lerp(a, b, t) {
      a = toRGB(a); b = toRGB(b);
      return { sky: a.sky.map(function (c, i) { return mix(c, b.sky[i], t); }), hills: a.hills.map(function (c, i) { return mix(c, b.hills[i], t); }), rim: mix(a.rim, b.rim, t) };
    }
    var h = hour;
    if (h >= 18.5 && h < 23) return lerp(PAL.dusk, PAL.night, (h - 18.5) / 4.5);
    if (h >= 23 || h < 6.5) { var u = (h >= 23 ? h - 23 : h + 1) / 7.5; return lerp(PAL.night, PAL.dawn, u); }
    return lerp(PAL.dawn, PAL.dusk, (h - 6.5) / 12);
  }
  // [base, amplitude, fréquence] : la crête la plus proche reste sous le titre ; sur le pré en
  // plein écran, les crêtes remontent (opt.ridges).
  var RIDGES = [[0.70, 0.05, 0.011], [0.79, 0.045, 0.017], [0.89, 0.035, 0.026]];
  function ridgeTop(i, x, H, seed, rs) {
    var r = (rs || RIDGES)[i], f = r[2], sd = seed + i * 1.7;
    return Math.round(H * r[0] + H * r[1] * (0.6 * Math.sin(x * f + sd) + 0.3 * Math.sin(2.3 * x * f + sd * 2) + 0.1 * Math.sin(5.1 * x * f + sd * 3)));
  }

  function nightScene(root, st) {
    var W = Math.max(320, root.clientWidth), H = root.clientHeight || 420;
    var now = new Date(), hour = st.hour >= 0 ? st.hour : now.getHours() + now.getMinutes() / 60;
    var seed = 3.1, fade = 0.28, pal = palAt(hour), midSky = pal.sky[2], RS = st.ridges || RIDGES;
    var at = function (c) { return mix(c, midSky, fade); };
    root.innerHTML = "";
    function layer(cls, w, h) {
      var c = document.createElement("canvas"); c.className = cls; c.setAttribute("aria-hidden", "true");
      root.appendChild(c); return surface(c, w || W, h || H);
    }
    // ciel : bandes plates, plus serrées en haut ; étoiles ; lune
    var sky = layer("sc-sky"), skyH = Math.round(H * 0.72);
    for (var i = 0; i < 9; i++) {
      var y0 = Math.round(skyH * Math.pow(i / 9, 0.8)), y1 = Math.round(skyH * Math.pow((i + 1) / 9, 0.8));
      sky.rect(0, y0, W, y1 - y0 + (i === 8 ? H - skyH : 0), interp(pal.sky, i / 8));
    }
    var R = rng(7), stars = [hex("#C3C8D6"), hex("#8E95AA"), hex("#636A80")];
    var nStars = Math.round(W * H / 5200);
    for (i = 0; i < nStars; i++) {
      var sx = Math.floor(R() * W), sy = Math.floor(R() * H * RS[0][0]);
      if (sy >= ridgeTop(0, sx, H, seed, RS) - 6) continue;
      var c = stars[R() < 0.12 ? 0 : R() < 0.5 ? 1 : 2];
      sky.px(sx, sy, c);
      if (R() < 0.06) { sky.px(sx - 1, sy, stars[2]); sky.px(sx + 1, sy, stars[2]); sky.px(sx, sy - 1, stars[2]); sky.px(sx, sy + 1, stars[2]); }
    }
    // la lune suit l'heure de la nuit, d'est en ouest
    var t = ((hour - 18.5 + 24) % 24) / 12, mx = Math.round(W * (0.93 - 0.3 * Math.min(Math.max(t, 0), 1))), my = Math.round(H * (0.1 + 0.08 * Math.abs(t - 0.5) * 2));
    var moonA = at(hex("#D9DCE6")), moonB = at(hex("#AEB4C4")), rr = 9;
    for (var yy = -rr; yy <= rr; yy++) for (var xx = -rr; xx <= rr; xx++) {
      if (xx * xx + yy * yy > rr * rr + 2) continue;
      var lit = (xx + 3) * (xx + 3) + (yy + 2) * (yy + 2) > rr * rr * 0.9 && xx > 0 ? moonB : moonA;
      sky.px(mx + xx, my + yy, (xx + 4) * (xx + 4) + (yy - 1) * (yy - 1) < 10 ? moonB : lit);
    }
    sky.flush();

    // nuages : rangées plates en deux tons, sur deux tuiles de 1280 px qui défilent en boucle
    var TILE = 1280, cw = Math.ceil(W / TILE + 1) * TILE;
    var cl = layer("sc-clouds", cw, Math.round(H * RS[0][0]));
    var cA = at(mix(pal.sky[3], hex("#9aa3bd"), 0.22)), cB = at(mix(pal.sky[2], hex("#9aa3bd"), 0.1));
    var RC = rng(11);
    for (var k = 0; k < 7; k++) {
      var x0 = Math.floor(RC() * TILE), y = Math.floor(H * (0.06 + RC() * (RS[0][0] - 0.2))), len = 60 + Math.floor(RC() * 140);
      for (var rep = 0; rep < cw / TILE; rep++) {
        var bx = x0 + rep * TILE;
        cl.rect(bx + 12, y, len - 24, 2, cA);
        cl.rect(bx, y + 2, len, 3, cA);
        cl.rect(bx + 6, y + 5, len - 20, 2, cB);
        if (bx + len > cw) { cl.rect(bx - cw + 12, y, len - 24, 2, cA); cl.rect(bx - cw, y + 2, len, 3, cA); }
      }
    }
    cl.flush();
    cl.canvas.style.setProperty("--tile", TILE + "px");

    // crêtes : du plus loin au plus proche, corps, ombre, liseré
    var rd = layer("sc-ridges"), near = mix(pal.hills[2], pal.hills[1], 0.6);
    for (var ri = 0; ri < 3; ri++) {
      var body = ri === 2 ? near : at(pal.hills[ri]);
      var shade = mix(body, [0, 0, 0, 255], 0.18), rim = ri === 2 ? mix(body, pal.rim, 0.35) : at(mix(pal.hills[ri], pal.rim, 0.55));
      for (var x = 0; x < W; x++) {
        var top = ridgeTop(ri, x, H, seed, RS);
        rd.rect(x, top, 1, H - top, body);
        if (ri < 2) rd.rect(x, top + Math.round((RS[ri + 1][0] - RS[ri][0]) * H * 0.55), 1, Math.max(2, Math.round((RS[ri + 1][0] - RS[ri][0]) * H * 0.2)), shade);
        rd.px(x, top, rim);
      }
    }
    // sous la crête la plus proche, le pré descend jusqu'en bas de la fenêtre : bandes en
    // aplat, de la couleur de la crête vers la nuit
    var low = 0;
    for (x = 0; x < W; x++) low = Math.max(low, ridgeTop(2, x, H, seed, RS));
    var groundY = low + Math.round(H * 0.06);
    if (groundY < H - 40) bands(rd, 0, groundY, W, H - groundY, [near, mix(near, hex("#05070D"), 0.6), hex("#05070D")], 10);
    rd.flush();

    // brume : une traînée par jour de silence (jusqu'à sept), plus haute avec les jours
    var fogDays = Math.min(7, st.fog || 0);
    if (fogDays > 0) {
      var fg = layer("sc-fog", cw, H), fc = at(hex("#8E95AA")), RF = rng(5);
      var lines = Math.round(8 + fogDays * 10);
      for (i = 0; i < lines; i++) {
        var fy = Math.round(H * (RS[2][0] + 0.06 - RF() * (0.06 + fogDays * 0.025))), fx = Math.floor(RF() * TILE), fl = 40 + Math.floor(RF() * 160);
        for (rep = 0; rep < cw / TILE; rep++) fg.rect(fx + rep * TILE, fy, fl, 1, fc);
      }
      fg.flush();
      fg.canvas.style.setProperty("--tile", TILE + "px");
    }

    // lanternes : une par geste urgent du plan d'action (12 au plus), posées sur la crête du milieu
    var n = Math.min(st.urgent || 0, 12);
    if (n > 0) {
      var lA = layer("sc-lan sc-lan-a"), lB = layer("sc-lan sc-lan-b"), lan = tok("lan"), glow = mix(lan, pal.sky[2], 0.35);
      for (i = 0; i < n; i++) {
        var lx = Math.round(W * (0.08 + 0.84 * (i + 0.5) / n + (hash(i + 1) - 0.5) * 0.6 / n));
        var ly = ridgeTop(1, lx, H, seed, RS) - 7;
        [lA, lB].forEach(function (L, j) {
          var r = { x: lx, y: ly, w: 4, h: 4 };
          dshadow(L, r, glow, { spread: j ? 14 : 22, strength: j ? 0.75 : 0.7, gamma: 1.6, seed: i + j * 31 });
          L.rect(lx + 1, ly + 4, 2, 4, mix(lan, pal.hills[1], 0.6));
          L.rect(lx, ly, 4, 4, lan);
        });
      }
      lA.flush(); lB.flush();
    }

    // lucioles : seulement pendant une collecte
    if (st.running) {
      var RL = rng(13);
      for (i = 0; i < 16; i++) {
        var f = document.createElement("i");
        f.className = "sc-fly";
        f.style.left = Math.round(RL() * W) + "px";
        f.style.top = Math.round(H * (RS[0][0] - 0.02 + RL() * (0.99 - RS[0][0]))) + "px";
        f.style.animationDuration = (3 + Math.round(RL() * 4)) + "s";
        f.style.animationDelay = (-RL() * 6).toFixed(1) + "s";
        root.appendChild(f);
      }
    }
    // étoile filante : une seule fois, en 10 pas, quand une faille vient d'être éteinte
    if (st.star && !still()) {
      var sc = layer("sc-star"), sxs = Math.round(W * 0.2 + hash(st.starSeed || 1) * W * 0.5), sys = Math.round(H * 0.08);
      var pos = 0, col = hex("#E6E9F2"), tail = hex("#8E95AA");
      (function step() {
        if (pos > 10) { sc.canvas.remove(); return; }
        for (var q = 0; q < sc.img.data.length; q++) sc.img.data[q] = 0;
        var hx = sxs + pos * 9, hy = sys + pos * 9;
        for (var tl = 1; tl < 12; tl++) sc.px(hx - tl, hy - tl, tail);
        sc.rect(hx, hy, 2, 2, col);
        sc.flush(); pos++;
        setTimeout(step, 70);
      })();
    }
  }

  // ---------------------------------------------------------------- branchement
  // En mode sobre, aucun graphique n'est dessiné : ce qu'il dit (son aria-label) est écrit
  // à sa place, en texte simple ; un graphique purement décoratif (data-alt="0") disparaît.
  function soberAlt(c) {
    var n = c.nextElementSibling;
    if (n && n.classList.contains("sober-alt")) return;
    var t = c.getAttribute("role") === "img" && c.getAttribute("data-alt") !== "0" ? c.getAttribute("aria-label") : "";
    if (!t) return;
    var p = document.createElement("p");
    p.className = "sober-alt";
    p.textContent = t;
    c.insertAdjacentElement("afterend", p);
  }
  function renderAll(root) {
    var calm = sober();
    if (!calm) document.querySelectorAll(".sober-alt").forEach(function (p) { p.remove(); });
    (root || document).querySelectorAll("canvas[data-meta]").forEach(function (c) {
      if (calm) { soberAlt(c); return; }
      var d;
      try { d = JSON.parse(c.getAttribute("data-meta")); } catch (e) { return; }
      if (K[d.kind]) K[d.kind](c, d);
    });
  }
  function onTheme() { tokenCache = {}; if (shown) shown = new WeakSet(); renderAll(); }
  var t = null, lastW = window.innerWidth, lastH = window.innerHeight;
  function soon() {
    // la hauteur seule ne compte que pour le pré, et seulement si elle change franchement
    // (la barre d'adresse d'un mobile qui se replie ne redessine rien)
    if (window.innerWidth === lastW && Math.abs(window.innerHeight - lastH) < 80) return;
    lastW = window.innerWidth; lastH = window.innerHeight;
    clearTimeout(t); t = setTimeout(function () { renderAll(); document.dispatchEvent(new Event("argonis:resize")); }, 160);
  }
  window.addEventListener("resize", soon);
  document.addEventListener("DOMContentLoaded", function () { renderAll(); });
  document.addEventListener("htmx:afterSettle", function (e) { renderAll(e.target); });
  document.addEventListener("argonis:theme", onTheme);
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(function () { renderAll(); });
  window.Atlas = { render: renderAll, sober: sober, scene: nightScene, metaSquares: metaSquares, atkLevels: atkLevels, agrad: agrad, still: still, tok: tok };
})();
