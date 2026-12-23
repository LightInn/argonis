// Atlas Nuit (docs/design/atlas.md) : la matière du dashboard.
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
//   - scene : le pré en pixel art, vivant (heure, météo, saison) ; lanternes, lucioles et brume
//     y disent un état réel.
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
    // Une navigation par le dock remplace le corps de la page : la sonde détachée ne lit plus
    // aucune couleur (tout sortirait noir), il faut la raccrocher.
    if (!probe || !probe.isConnected) { probe = document.createElement("i"); probe.style.display = "none"; document.body.appendChild(probe); }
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

  // Barres fusionnées des gravités d'une liste : les parts bout à bout ; là où deux se
  // touchent, la trame les mélange sur 18 px au plus (le tiers de la plus petite).
  K.sevbar = function (c, d) {
    var W = widthOf(c, 120), H = 10, s = surface(c, W, H), total = d.parts.reduce(function (a, b) { return a + b; }, 0);
    if (!total) return;
    var spans = [], x = 0, acc = 0;
    d.parts.forEach(function (n, i) {
      if (!n) return;
      acc += n;
      var end = Math.round(acc / total * W);
      spans.push({ x0: x, x1: Math.max(end, x + 2), c: tok(SEV_ORDER[i]) });
      x = end;
    });
    spans.forEach(function (p) { s.rect(p.x0, 0, p.x1 - p.x0, H, p.c); });
    for (var i = 1; i < spans.length; i++) {
      var a = spans[i - 1], b = spans[i], half = Math.min(9, Math.floor(Math.min(a.x1 - a.x0, b.x1 - b.x0) / 3));
      if (half < 2) continue;
      var mask = atkLevels(2 * half, H, function (px) { return (px + 0.5) / (2 * half); }, 1);
      for (var yy = 0; yy < H; yy++) for (var xx = 0; xx < 2 * half; xx++) s.px(b.x0 - half + xx, yy, mask[yy * 2 * half + xx] ? b.c : a.c);
    }
    appear(s);
  };
  var SEV_ORDER = ["crit", "haute", "moy", "basse", "rang"];

  // ---------------------------------------------------------------- le pré
  // Un paysage japonisant en pixel art, qui vit : le ciel suit l'heure réelle (aube, jour,
  // crépuscule, nuit), la météo change toutes les trois heures (clair, nuageux, pluie, neige en
  // hiver, brume du matin), la saison colore l'arbre (cerisier en fleurs, feuillage, érable
  // rouge, branches nues). Un mont enneigé, un torii dans l'étang, des pins, une pagode.
  //
  // Ce qui dit un état (le reste n'est que la vie du pré) :
  //   - les lanternes de pierre allumées : un geste urgent à faire, une chacune (12 au plus) ;
  //   - les lucioles : une collecte en cours ;
  //   - la brume épaisse qui monte : un serveur muet, plus haute avec les jours de silence ;
  //   - l'étoile filante la nuit, la grue le jour : une faille vient d'être éteinte.
  // La vie : oiseaux le jour, chauves-souris la nuit, grenouilles qui sautent d'un nénuphar à
  // l'autre, ronds dans l'eau, pétales ou feuilles qui tombent. Tout s'arrête sous
  // prefers-reduced-motion, en mode sobre et quand l'onglet est caché.
  var PAL = {
    night: { sky: ["#04060D", "#070B17", "#0B1122", "#111a30", "#1b2640"], hills: ["#151e34", "#0f1628", "#0a0f1c"], rim: "#2c3a5e", water: "#0b1222", light: 0 },
    dawn: { sky: ["#0a0f22", "#161b38", "#272a4c", "#4a3c5a", "#a8705e"], hills: ["#2c2742", "#1d1a2f", "#110f1c"], rim: "#d08a6a", water: "#2a2238", light: 0.55 },
    day: { sky: ["#0c182c", "#13253f", "#1c3452", "#2a4a68", "#5a7f99"], hills: ["#2e495b", "#1d3343", "#12202d"], rim: "#8fb3c4", water: "#1f3b54", light: 1 },
    dusk: { sky: ["#0a0d20", "#171836", "#2a1f44", "#4a2a4c", "#b8664c"], hills: ["#2d203c", "#1d152b", "#100c18"], rim: "#e0926a", water: "#291b30", light: 0.45 }
  };
  var KEYS = [[0, "night"], [5, "night"], [6.5, "dawn"], [9, "day"], [16, "day"], [18.5, "dusk"], [20.5, "night"], [24, "night"]];
  function palAt(hour) {
    function rgb(p) { return { sky: p.sky.map(hex), hills: p.hills.map(hex), rim: hex(p.rim), water: hex(p.water), light: p.light }; }
    for (var i = 0; i < KEYS.length - 1; i++) {
      var a = KEYS[i], b = KEYS[i + 1];
      if (hour >= a[0] && hour <= b[0]) {
        var t = (hour - a[0]) / Math.max(b[0] - a[0], 1e-6), A = rgb(PAL[a[1]]), B = rgb(PAL[b[1]]);
        return {
          sky: A.sky.map(function (c, j) { return mix(c, B.sky[j], t); }), hills: A.hills.map(function (c, j) { return mix(c, B.hills[j], t); }),
          rim: mix(A.rim, B.rim, t), water: mix(A.water, B.water, t), light: A.light + (B.light - A.light) * t
        };
      }
    }
    return rgb(PAL.night);
  }
  function seasonOf(d) {
    var m = d.getMonth();
    return m >= 2 && m <= 4 ? "spring" : m >= 5 && m <= 7 ? "summer" : m >= 8 && m <= 10 ? "autumn" : "winter";
  }
  // La météo : tirée de la date et de la tranche de trois heures, la même pour tout le monde.
  function weatherAt(d, season) {
    var day = Math.floor((d.getTime() - d.getTimezoneOffset() * 60000) / 86400000), h = d.getHours();
    var r = hash(day * 8 + Math.floor(h / 3) + 0.37);
    if (r < 0.42) return "clear";
    if (r < 0.66) return "cloudy";
    if (r < 0.82) return season === "winter" ? "snow" : "rain";
    return h >= 4 && h < 12 ? "mist" : "cloudy";
  }
  // Phase de la lune : 0 nouvelle, 0,5 pleine (nouvelle lune de référence : 6 janvier 2000).
  function moonPhase(d) { var p = ((d.getTime() / 86400000 - 10957.76) / 29.530588) % 1; return p < 0 ? p + 1 : p; }
  function smooth(a, b, x) { var t = Math.min(Math.max((x - a) / (b - a), 0), 1); return t * t * (3 - 2 * t); }

  // [base, amplitude, fréquence] des trois plans.
  var RIDGES = [[0.64, 0.05, 0.011], [0.74, 0.04, 0.017], [0.86, 0.035, 0.026]];
  function ridgeTop(i, x, H, seed, rs) {
    var r = (rs || RIDGES)[i], f = r[2], sd = seed + i * 1.7;
    return Math.round(H * r[0] + H * r[1] * (0.6 * Math.sin(x * f + sd) + 0.3 * Math.sin(2.3 * x * f + sd * 2) + 0.1 * Math.sin(5.1 * x * f + sd * 3)));
  }

  function scene(root, st) {
    var W = Math.max(320, root.clientWidth), H = root.clientHeight || 420;
    var now = new Date(), hour = st.hour >= 0 ? st.hour : now.getHours() + now.getMinutes() / 60;
    var season = st.season || seasonOf(now), weather = st.weather || weatherAt(now, season);
    var seed = 3.1, fade = 0.28, pal = palAt(hour), RS = st.ridges || RIDGES, L = pal.light;
    // La marge de part et d'autre du contenu : les éléments qui l'encadrent s'y logent.
    var G = st.gutter >= 44 ? Math.min(st.gutter, 160) : 0;
    var wet = weather === "rain" || weather === "snow";
    if (weather !== "clear") {
      var gray = hex("#3a4152"), gw = weather === "cloudy" || weather === "mist" ? 0.2 : 0.36;
      pal.sky = pal.sky.map(function (c) { return mix(c, mix(gray, c, 0.5), gw); });
    }
    var midSky = pal.sky[2], at = function (c) { return mix(c, midSky, fade); };
    var night = function (c, k) { return mix(c, pal.hills[1], (k === undefined ? 0.5 : k) * (1 - L)); };
    var gen = root._gen = (root._gen || 0) + 1;
    root.innerHTML = "";
    var TILE = 1280, cw = Math.ceil(W / TILE + 1) * TILE, i, x, y;
    function layer(cls, w, h) {
      var c = document.createElement("canvas"); c.className = cls; c.setAttribute("aria-hidden", "true");
      root.appendChild(c); return surface(c, w || W, h || H);
    }
    var R = rng(7);

    // ---- ciel : bandes plates, plus serrées en haut
    var sky = layer("sc-sky"), skyH = Math.round(H * RS[1][0]), NB = 12;
    for (i = 0; i < NB; i++) {
      var y0 = Math.round(skyH * Math.pow(i / NB, 0.8)), y1 = Math.round(skyH * Math.pow((i + 1) / NB, 0.8));
      sky.rect(0, y0, W, y1 - y0 + (i === NB - 1 ? H - skyH : 0), interp(pal.sky, i / (NB - 1)));
    }
    // étoiles : la nuit, par temps dégagé
    var starK = Math.max(0, 1 - L / 0.55) * (weather === "clear" ? 1 : weather === "cloudy" ? 0.35 : 0);
    var stars = [hex("#C3C8D6"), hex("#8E95AA"), hex("#636A80")], nStars = Math.round(W * H / 5200 * starK);
    for (i = 0; i < nStars; i++) {
      var sx = Math.floor(R() * W), sy = Math.floor(R() * H * RS[0][0]);
      if (sy >= ridgeTop(0, sx, H, seed, RS) - 30) continue;
      sky.px(sx, sy, stars[R() < 0.12 ? 0 : R() < 0.5 ? 1 : 2]);
      if (R() < 0.06) { sky.px(sx - 1, sy, stars[2]); sky.px(sx + 1, sy, stars[2]); sky.px(sx, sy - 1, stars[2]); sky.px(sx, sy + 1, stars[2]); }
    }
    // la lune, avec sa vraie phase ; le soleil le jour
    var light = null; // astre à refléter dans l'étang : {x, c}
    if (L < 0.5 && !wet) {
      var t = ((hour - 18.5 + 24) % 24) / 12, mx = Math.round(W * (0.93 - 0.3 * Math.min(Math.max(t, 0), 1))), my = Math.round(H * (0.1 + 0.08 * Math.abs(t - 0.5) * 2));
      var ph = moonPhase(now), kc = Math.cos(2 * Math.PI * ph), rr = 9, moon = at(hex("#D9DCE6")), dark = mix(pal.sky[1], moon, 0.12);
      for (var yy = -rr; yy <= rr; yy++) for (var xx = -rr; xx <= rr; xx++) {
        if (xx * xx + yy * yy > rr * rr + 2) continue;
        var w = Math.sqrt(Math.max(rr * rr - yy * yy, 0)), on = ph < 0.5 ? xx >= w * kc : xx <= -w * kc;
        sky.px(mx + xx, my + yy, on ? ((xx + 4) * (xx + 4) + (yy - 1) * (yy - 1) < 10 ? mix(moon, pal.sky[2], 0.25) : moon) : dark);
      }
      if (kc < 0.9) light = { x: mx, c: mix(moon, pal.water, 0.45) };
    } else if (L >= 0.3 && !wet) {
      var ts = Math.min(Math.max((hour - 6) / 13, 0), 1), sxp = Math.round(W * (0.95 - 0.32 * ts)), syp = Math.round(H * (0.07 + 0.2 * Math.abs(ts - 0.5) * 2));
      var low = Math.abs(ts - 0.5) > 0.35, sun = at(low ? hex("#E8A06A") : hex("#E9E4CF")), sr = low ? 12 : 9;
      dshadow(sky, { x: sxp - sr, y: syp - sr, w: 2 * sr, h: 2 * sr }, mix(sun, pal.sky[2], 0.55), { spread: 18, strength: 0.45, gamma: 1.6, seed: 3 });
      for (yy = -sr; yy <= sr; yy++) for (xx = -sr; xx <= sr; xx++) if (xx * xx + yy * yy <= sr * sr + 2) sky.px(sxp + xx, syp + yy, sun);
      light = { x: sxp, c: mix(sun, pal.water, 0.4) };
    }

    // ---- le mont, enneigé, au loin à droite
    var baseY = Math.round(H * (RS[0][0] + RS[0][1] * 1.2)), mh = Math.round(Math.min(H * RS[0][0] * 0.34, W * 0.09, H * 0.22)), px0 = Math.round(W * 0.78);
    if (W > 520 && mh > 24) {
      var body = at(mix(pal.hills[0], pal.sky[3], 0.55)), shade = mix(body, [0, 0, 0, 255], 0.1);
      var snow = at(mix(hex("#dfe6f0"), pal.sky[3], 0.74 - 0.2 * L)), snowLine = season === "winter" ? 0.42 : season === "summer" ? 0.16 : 0.27;
      for (var dd = 0; dd <= mh; dd++) {
        var half = Math.round(dd * 0.9 + dd * dd / mh * 0.8) + 2, yy2 = baseY - mh + dd;
        for (x = px0 - half; x <= px0 + half; x++) {
          var jag = hash(Math.floor(x / 3) * 0.37) * mh * 0.08, c = dd < mh * snowLine + jag ? snow : x > px0 + dd * 0.2 ? shade : body;
          sky.px(x, yy2, c);
        }
      }
    }
    sky.flush();

    // ---- nuages : rangées plates en deux tons, sur des tuiles de 1280 px qui défilent
    var nClouds = { clear: 4, cloudy: 11, rain: 14, snow: 13, mist: 6 }[weather];
    var cl = layer("sc-clouds", cw, Math.round(H * RS[0][0]));
    var cTone = wet ? mix(pal.sky[3], hex("#5a6070"), 0.4) : mix(pal.sky[3], hex("#c8cfdc"), 0.1 + 0.22 * L);
    var cA = at(cTone), cB = at(mix(pal.sky[2], cTone, 0.5)), RC = rng(11);
    for (var k = 0; k < nClouds; k++) {
      var x0 = Math.floor(RC() * TILE), cy = Math.floor(H * (0.05 + RC() * (RS[0][0] - 0.22))), len = 60 + Math.floor(RC() * (wet ? 260 : 150)), th2 = wet ? 3 : 2;
      for (var rep = 0; rep < cw / TILE; rep++) {
        var bx = x0 + rep * TILE;
        cl.rect(bx + 12, cy, len - 24, 2, cA);
        cl.rect(bx, cy + 2, len, th2 + 1, cA);
        cl.rect(bx + 6, cy + 3 + th2, len - 20, 2, cB);
      }
    }
    cl.flush();
    cl.canvas.style.setProperty("--tile", TILE + "px");

    // ---- crêtes : du plus loin au plus proche ; des pins sur leurs crêtes, une pagode
    var rd = layer("sc-ridges");
    function pine(s, cx, by, h, c) {
      for (var r = 0; r < h; r++) { var hw = Math.floor(r / 2) + (r === h - 1 ? 0 : 0); s.rect(cx - hw, by - h + r, 2 * hw + 1, 1, c); }
      s.rect(cx, by, 1, 2, c);
    }
    function pagoda(s, cx, by, h, c) {
      var tiers = 4, tierH = Math.max(3, Math.round(h / (tiers + 1.6)));
      for (var t2 = 0; t2 < tiers; t2++) {
        var ty = by - (t2 + 1) * tierH, rw = Math.max(5, Math.round(h * 0.7 - t2 * h * 0.12)), bw = Math.max(3, Math.round(rw * 0.5));
        s.rect(cx - Math.floor(bw / 2), ty + 2, bw, tierH - 1, c);
        s.rect(cx - Math.floor(rw / 2), ty, rw, 2, c);
        s.px(cx - Math.floor(rw / 2) - 1, ty - 1, c); s.px(cx + Math.ceil(rw / 2), ty - 1, c);
      }
      s.rect(cx, by - tiers * tierH - Math.round(h * 0.25), 1, Math.round(h * 0.25), c);
    }
    var RP = rng(23);
    for (var ri = 0; ri < 2; ri++) {
      var rb = at(pal.hills[ri]), rsh = mix(rb, [0, 0, 0, 255], 0.18), rim = at(mix(pal.hills[ri], pal.rim, 0.55)), gap = (RS[ri + 1][0] - RS[ri][0]) * H;
      for (x = 0; x < W; x++) {
        var top = ridgeTop(ri, x, H, seed, RS);
        rd.rect(x, top, 1, H - top, rb);
        rd.rect(x, top + Math.round(gap * 0.55), 1, Math.max(2, Math.round(gap * 0.2)), rsh);
        rd.px(x, top, rim);
      }
      var pc = mix(rb, [0, 0, 0, 255], ri ? 0.32 : 0.22);
      for (x = Math.floor(RP() * 20); x < W; x += (ri ? 22 : 11) + Math.floor(RP() * (ri ? 40 : 18))) {
        if (ri === 0 && x > px0 - mh * 1.6 && x < px0 + mh * 1.6) continue; // pas de pins devant le mont
        pine(rd, x, ridgeTop(ri, x, H, seed, RS) + 1, (ri ? 6 : 4) + Math.floor(RP() * (ri ? 6 : 4)), pc);
      }
      if (ri === 1 && W > 600) { var pgx = Math.round(W * 0.17); pagoda(rd, pgx, ridgeTop(1, pgx, H, seed, RS) + 2, Math.max(16, Math.min(44, Math.round(gap * 1.1))), mix(rb, [0, 0, 0, 255], 0.38)); }
    }

    // berges : une berge au premier plan, en U : basse au milieu (l'étang s'y voit), elle
    // remonte sur les côtés jusqu'au pied des collines ; dessinée après l'étang
    var near = mix(pal.hills[2], pal.hills[1], 0.6), nearRim = season === "winter" ? at(mix(near, hex("#dfe6f0"), 0.5)) : mix(near, pal.rim, 0.35);
    var bank = new Int32Array(W), shoreY = Math.round(H * (RS[2][0] + RS[2][1] * 0.6));
    for (x = 0; x < W; x++) {
      var u = Math.abs(x / W - 0.5) * 2, kk2 = smooth(0.3, 0.9, u), wob = ridgeTop(2, x, H, seed, RS) - H * RS[2][0];
      var edge = Math.round(H * RS[1][0] + H * RS[1][1] * 0.5 + wob * 0.6);
      bank[x] = Math.round(shoreY + wob * 0.3 - kk2 * (shoreY - edge));
    }
    // ---- l'étang : il prend le bas de la scène ; les berges ne remontent que sur les côtés
    var lakeY = Math.round(H * (RS[1][0] + RS[1][1] * 0.9)), lakeH = H - lakeY;
    bands(rd, 0, lakeY, W, lakeH, [mix(pal.sky[4], pal.water, 0.5), pal.water, mix(pal.water, [0, 0, 0, 255], 0.45)], 9, function (q) { return Math.pow(q, 0.6); });
    // reflet de l'astre : des tirets qui rétrécissent
    if (light) for (y = lakeY + 2; y < Math.min(H, lakeY + 60); y += 3) {
      var lw = Math.max(1, Math.round(9 - (y - lakeY) / 8 + hash(y) * 4));
      rd.rect(light.x - Math.floor(lw / 2) + Math.round((hash(y * 3) - 0.5) * 4), y, lw, 1, light.c);
    }
    // vaguelettes fixes
    var ripC = mix(pal.water, mix(pal.sky[4], hex("#ffffff"), 0.2), 0.35), RW = rng(31);
    for (i = 0; i < Math.round(W / 40); i++) rd.rect(Math.floor(RW() * W), lakeY + 3 + Math.floor(RW() * Math.min(lakeH - 4, H * 0.15)), 2 + Math.floor(RW() * 6), 1, ripC);

    // le torii, debout dans l'eau, et son reflet tremblé
    var visible = Math.max(12, bank[Math.round(W * 0.56)] - lakeY);
    var th = Math.max(14, Math.min(46, Math.round(H * (RS[2][0] - RS[0][0]) * 0.6))), tw = Math.round(th * 1.05);
    var tcx = Math.round(W * 0.56), tbase = lakeY + Math.max(4, Math.min(Math.round(th * 0.28), visible - 8));
    var tcol = night(at(hex("#c4472f")), 0.55), tdark = mix(tcol, [0, 0, 0, 255], 0.3), tpix = [];
    function trect(x1, y1, w1, h1, c) { for (var a = 0; a < h1; a++) for (var b = 0; b < w1; b++) tpix.push([x1 + b, y1 + a, c]); }
    var ttop = tbase - th, half2 = Math.floor(tw / 2);
    trect(tcx - half2 - 3, ttop, tw + 6, 2, tcol);
    trect(tcx - half2 - 4, ttop - 1, 2, 1, tcol); trect(tcx + half2 + 2, ttop - 1, 2, 1, tcol);
    trect(tcx - half2 - 1, ttop + 2, tw + 2, 1, tdark);
    trect(tcx - half2, ttop + Math.round(th * 0.3), tw, 2, tcol);
    trect(tcx, ttop + 3, 1, Math.round(th * 0.3) - 3, tdark);
    trect(tcx - half2 + 2, ttop + 3, 2, th - 3, tcol); trect(tcx + half2 - 3, ttop + 3, 2, th - 3, tcol);
    tpix.forEach(function (p) {
      rd.px(p[0], p[1], p[2]);
      var ry = tbase + (tbase - p[1]);
      if (ry < H && (ry - tbase) % 3 !== 2) rd.px(p[0] + ((ry >> 1) & 1), ry, mix(p[2], pal.water, 0.62));
    });
    // nénuphars (pas en hiver), autour du torii
    var pads = [];
    if (season !== "winter") {
      var padC = night(mix(hex("#3f6b45"), pal.water, 0.35), 0.4), padD = mix(padC, [0, 0, 0, 255], 0.25);
      [[-1.5, 0.35], [1.4, 0.6], [-0.5, 0.85], [2.3, 0.3], [-2.4, 0.7]].forEach(function (o) {
        var px1 = Math.round(tcx + o[0] * tw), py1 = Math.round(tbase + 2 + o[1] * Math.max(4, Math.min(visible - 10, 26)));
        if (px1 < 4 || px1 > W - 5 || py1 >= bank[px1] - 2 || py1 >= bank[px1 - 3] - 2 || py1 >= bank[px1 + 3] - 2) return;
        rd.rect(px1 - 3, py1, 7, 1, padC); rd.rect(px1 - 2, py1 - 1, 5, 1, padC); rd.px(px1 + 1, py1 - 1, padD);
        pads.push({ x: px1, y: py1 - 1 });
      });
    }

    for (x = 0; x < W; x++) { rd.rect(x, bank[x], 1, H - bank[x], near); rd.px(x, bank[x], nearRim); }
    // l'arbre de la saison, sur la berge de gauche
    if (W > 700) {
      var trx = Math.round(W * 0.09), trb = bank[trx], trh = Math.max(16, Math.round(th * 0.95)), bark = night(mix(hex("#3a2a24"), near, 0.3), 0.5);
      for (y = 0; y < trh; y++) rd.rect(trx + Math.round(Math.sin(y * 0.15) * 2), trb - y, 2, 1, bark);
      var ctop = trb - trh, crx = Math.round(trh * 0.75), cry = Math.round(trh * 0.38);
      var leaves = { spring: ["#e7a3b6", "#c97b93", "#f2c4d0"], summer: ["#3f6b45", "#2f5236", "#4f7d4f"], autumn: ["#d0603a", "#a8432c", "#e08a3c"], winter: ["#d8dde6", "#aab1bf"] }[season].map(function (h) { return night(at(hex(h)), 0.55); });
      var RT = rng(41);
      if (season === "winter") {
        for (i = 0; i < 5; i++) { var bxx = trx, byy = ctop + Math.round(cry * 0.6), dir = i % 2 ? 1 : -1; for (k = 0; k < crx * 0.8; k++) rd.px(bxx + dir * k, byy - Math.round(k * (0.3 + i * 0.08)), bark); }
        for (i = 0; i < 14; i++) rd.rect(trx + Math.round((RT() - 0.5) * crx * 1.6), ctop + Math.round(RT() * cry), 2, 1, leaves[0]);
      } else {
        for (i = 0; i < 130; i++) {
          var a2 = RT() * Math.PI * 2, rr2 = Math.sqrt(RT());
          rd.rect(trx + Math.round(Math.cos(a2) * rr2 * crx), ctop + Math.round(Math.sin(a2) * rr2 * cry), 3, 2, leaves[Math.floor(RT() * leaves.length)]);
        }
      }
      var tree = { x: trx, y: ctop, rx: crx, ry: cry, c: leaves };
    }
    // un pin noir à plateaux, sur la berge de droite
    if (W > 700) {
      var pnx = Math.round(W * (G ? 0.85 : 0.93)), pnb = bank[pnx], pnh = Math.max(14, Math.round(th * 0.8)), pinC = night(at(hex("#24402f")), 0.5);
      for (y = 0; y < pnh; y++) rd.rect(pnx - Math.round(y * 0.25), pnb - y, 2, 1, night(mix(hex("#3a2a24"), near, 0.3), 0.5));
      [[0.55, 0.7], [0.8, 0.5], [1, 0.35]].forEach(function (p) {
        var py2 = pnb - Math.round(pnh * p[0]), pw = Math.round(pnh * p[1] * 1.6), pxc = pnx - Math.round(pnh * p[0] * 0.25);
        rd.rect(pxc - Math.floor(pw / 2), py2, pw, 2, pinC); rd.rect(pxc - Math.floor(pw / 2) + 2, py2 - 1, pw - 4, 1, pinC);
      });
    }
    rd.flush();

    // ---- lanternes de pierre sur les berges : allumées, une par geste urgent (12 au plus)
    var nLit = Math.min(st.urgent || 0, 12), slots = Math.max(nLit, 4), stone = night(mix(pal.hills[1], hex("#8a8f9c"), 0.3 + 0.3 * L), 0.3);
    var lanPos = [];
    for (i = 0; i < slots; i++) {
      var left = i % 2 === 0, j2 = Math.floor(i / 2), per = Math.ceil(slots / 2);
      var lx = Math.round(W * (left ? 0.04 + 0.22 * (j2 + 0.5) / per : 0.96 - 0.22 * (j2 + 0.5) / per));
      lanPos.push({ x: lx - 3, y: bank[lx] - 11, on: i < nLit });
    }
    function toro(s, p, on) {
      var X = p.x, Y = p.y, win = on ? tok("lan") : mix(stone, [0, 0, 0, 255], 0.45);
      s.px(X + 3, Y, stone); s.rect(X + 1, Y + 1, 5, 1, stone); s.rect(X, Y + 2, 7, 1, stone);
      s.rect(X + 1, Y + 3, 5, 3, stone); s.rect(X + 2, Y + 3, 3, 3, win);
      s.rect(X + 1, Y + 6, 5, 1, stone); s.rect(X + 2, Y + 7, 3, 3, stone); s.rect(X + 1, Y + 10, 5, 1, stone);
    }
    var lA = layer("sc-lan sc-lan-a"), lB = nLit ? layer("sc-lan sc-lan-b") : null, glow = mix(tok("lan"), pal.sky[2], 0.35);
    lanPos.forEach(function (p, n) {
      [lA, lB].forEach(function (Ly, j) {
        if (!Ly) return;
        if (p.on) dshadow(Ly, { x: p.x + 2, y: p.y + 3, w: 3, h: 3 }, glow, { spread: j ? 12 : 18, strength: j ? 0.75 : 0.7, gamma: 1.6, seed: n + j * 31 });
        toro(Ly, p, p.on);
      });
    });
    lA.flush(); if (lB) lB.flush();

    var lakeMaxY = Math.max(lakeY + 8, Math.min(H - 2, lakeY + visible));
    var boughs = [];
    if (G) {
      cascade(); bamboo(); branch();
    }
    boat();

    // ---- la cascade, à droite : des strates de rocher, deux chutes et leur écume
    function cascade() {
      var x0 = W - G - 28, top = Math.round(H * 0.42), foot = Math.min(H - 6, lakeY + Math.round((H - lakeY) * 0.5)), mid = Math.round(top + (foot - top) * 0.52);
      var rk = layer("sc-cliff"), rock = night(at(mix(pal.hills[0], hex("#3d4358"), 0.4 + 0.2 * L)), 0.3), shade = mix(rock, [0, 0, 0, 255], 0.34), lit = mix(rock, pal.rim, 0.5);
      var cap = season === "winter" ? night(at(hex("#dfe6f0")), 0.3) : night(at(hex("#3f6b45")), 0.4), Rk = rng(53);
      // des strates : chacune avance un peu plus que celle du dessus, avec son arête éclairée
      for (var yy = top, n = 0; yy < H; n++) {
        var hgt = 12 + Math.floor(Rk() * 18), t4 = Math.min(1, (yy - top) / Math.max(foot - top, 1));
        var edge = Math.round(x0 + G * 0.42 * (1 - t4) + (Rk() - 0.5) * 22 - (n % 3 === 0 ? 10 : 0));
        rk.rect(edge, yy, W - edge, hgt, n % 2 ? rock : mix(rock, shade, 0.45));
        rk.rect(edge, yy, W - edge, 2, lit);
        rk.rect(edge + 3, yy + hgt - 3, W - edge - 3, 3, shade);
        for (var k4 = 0; k4 < 3; k4++) rk.rect(edge + 6 + Math.floor(Rk() * Math.max(1, W - edge - 10)), yy + 3, 2, 4 + Math.floor(Rk() * (hgt - 6)), shade);
        for (var tuft = edge; tuft < edge + 26; tuft += 3) if (Rk() < (season === "winter" ? 0.8 : 0.45)) rk.rect(tuft, yy - 1 - Math.floor(Rk() * 2), 3, 2, cap);
        yy += hgt;
      }
      // un pin penché au sommet
      var tx = Math.round(W - G * 0.2), bark = night(at(hex("#3a2a24")), 0.45), leafC = night(at(hex("#24402f")), 0.35);
      for (var d = 0; d < 34; d++) rk.rect(tx - Math.round(d * 0.5), top - d, 3, 1, bark);
      [[12, 34], [22, 28], [32, 20]].forEach(function (o) {
        var cx2 = tx - Math.round(o[0] * 0.5), cy2 = top - o[0];
        rk.rect(cx2 - (o[1] >> 1), cy2, o[1], 3, leafC); rk.rect(cx2 - (o[1] >> 1) + 4, cy2 - 2, o[1] - 8, 2, leafC);
        if (season === "winter") rk.rect(cx2 - (o[1] >> 1) + 5, cy2 - 3, o[1] - 12, 1, cap);
      });
      rk.flush();
      var water = mix(pal.water, hex("#9cc4e4"), 0.45 + 0.2 * L), white = mix(water, hex("#ffffff"), 0.6), deep = mix(water, pal.water, 0.45);
      var tile = document.createElement("canvas"), ts = surface(tile, 32, 64), Rw = rng(57);
      ts.rect(0, 0, 32, 64, deep);
      for (var i2 = 0; i2 < 110; i2++) ts.rect(Math.floor(Rw() * 32), Math.floor(Rw() * 64), Rw() < 0.3 ? 2 : 1, 4 + Math.floor(Rw() * 14), Rw() < 0.35 ? white : water);
      ts.flush();
      var url = "url(" + tile.toDataURL() + ")";
      function fall(x, y1, y2, wide) {
        var el = document.createElement("div");
        el.className = "sc-fall"; el.setAttribute("aria-hidden", "true");
        el.style.left = x + "px"; el.style.top = y1 + "px"; el.style.width = wide + "px"; el.style.height = (y2 - y1) + "px";
        el.style.backgroundImage = url;
        el.style.setProperty("--size", "64px");
        root.appendChild(el);
      }
      var w1 = Math.max(8, Math.round(G * 0.12)), w2 = Math.max(14, Math.round(G * 0.24)), x1 = Math.round(W - G * 0.42), x2 = Math.round(W - G * 0.72);
      fall(x1, top, mid, w1);
      fall(x2, mid, foot, w2);
      var foam = layer("sc-foam");
      function splash(cx3, cy3, wide, n3) {
        for (var f2 = 0; f2 < n3; f2++) {
          var dx = (Rw() + Rw() - 1) * (wide + 14), dy = Rw() * Rw() * -10 + Rw() * 4;
          foam.rect(Math.round(cx3 + dx), Math.round(cy3 + dy), Rw() < 0.35 ? 3 : 2, Rw() < 0.2 ? 2 : 1, Rw() < 0.55 ? white : water);
        }
      }
      foam.rect(x1 - 4, top, w1 + 8, 2, white);
      foam.rect(x2 - 6, mid - 1, x1 - x2 + w1 + 10, 4, water);
      splash(x1 + w1 / 2, mid, w1, 60);
      splash(x2 + w2 / 2, foot, w2, 150);
      foam.flush();
    }

    // ---- les bambous, à gauche : deux rangs, celui de devant se balance
    function bamboo() {
      var RB = rng(67), green = hex("#3f6b45"), snow2 = night(at(hex("#dfe6f0")), 0.35);
      [{ n: 4, w: 4, tone: night(at(mix(green, pal.sky[2], 0.45)), 0.55), cls: "sc-bamboo" }, { n: 3, w: 8, tone: night(at(mix(green, hex("#7fa65a"), 0.3)), 0.35), cls: "sc-bamboo sc-sway" }].forEach(function (row, depth) {
        var ly = layer(row.cls), dark = mix(row.tone, [0, 0, 0, 255], 0.35), lit = mix(row.tone, hex("#ffffff"), 0.14);
        function leaf(x0, y0, dir, slope, len) {
          for (var d = 0; d < len; d++) {
            var thick = d < 2 || d > len - 4 ? 1 : d > len * 0.25 && d < len * 0.65 ? 4 : 2;
            ly.rect(Math.round(x0 + dir * d), Math.round(y0 + d * slope), 1, thick, row.tone);
          }
          if (season === "winter" && RB() < 0.5) ly.rect(Math.round(x0 + dir * len * 0.3), Math.round(y0 + len * 0.3 * slope) - 1, Math.round(len * 0.4), 1, snow2);
        }
        for (var i3 = 0; i3 < row.n; i3++) {
          var x0 = Math.round(G * (depth ? [0.08, 0.34, 0.66][i3] : [0.0, 0.2, 0.5, 0.82][i3]) + RB() * 8), top = Math.round(H * (0.04 + RB() * (depth ? 0.34 : 0.2)));
          var lean = (RB() - 0.35) * G * 0.4, seg = 34 + Math.floor(RB() * 18), at0 = Math.floor(RB() * seg);
          for (var yy = H; yy >= top; yy--) {
            var x = Math.round(x0 + lean * Math.pow((H - yy) / H, 2));
            var joint = (yy + at0) % seg;
            ly.rect(x, yy, row.w, 1, joint === 0 ? dark : row.tone);
            if (joint !== 0) { ly.rect(x, yy, row.w >> 2, 1, lit); ly.rect(x + row.w - (row.w >> 2), yy, row.w >> 2, 1, dark); }
            if (joint === 1) ly.rect(x - 1, yy, row.w + 2, 1, lit);
            if (joint === 0 && yy < H * 0.85 && RB() < (depth ? 0.8 : 0.6)) {
              var dir = RB() < 0.72 ? 1 : -1;
              for (var lf = 0; lf < 3; lf++) leaf(x + (dir > 0 ? row.w : 0), yy + lf * 2 - 2, dir, 0.15 + lf * 0.28 + RB() * 0.2, 18 + Math.floor(RB() * (depth ? 22 : 14)));
            }
          }
          for (var tl = 0; tl < 4; tl++) leaf(Math.round(x0 + lean * Math.pow((H - top) / H, 2)), top + tl, tl % 2 ? -1 : 1, -0.5 + tl * 0.3, 18 + Math.floor(RB() * 14));
        }
        ly.flush();
      });
    }

    // ---- la branche, en haut à droite, et ses lanternes de papier (décor : elles ne comptent rien)
    function branch() {
      var br = layer("sc-branch"), bark = night(at(hex("#3a2a24")), 0.45), RBr = rng(73);
      var reach = Math.round(G + Math.min(220, W * 0.1)), y0 = Math.round(H * 0.07);
      var tones = { spring: ["#e7a3b6", "#c97b93", "#f2c4d0"], summer: ["#3f6b45", "#2f5236", "#4f7d4f"], autumn: ["#d0603a", "#a8432c", "#e08a3c"], winter: ["#d8dde6", "#aab1bf"] }[season].map(function (h) { return night(at(hex(h)), 0.5); });
      function along(q) { return { x: W - reach * q, y: y0 + Math.sin(q * 3.1) * 14 + q * H * 0.05 }; }
      for (var d = 0; d <= reach; d++) {
        var p = along(d / reach), th3 = Math.max(2, Math.round(9 - 7 * d / reach));
        br.rect(Math.round(p.x), Math.round(p.y), 2, th3, bark);
      }
      [0.12, 0.3, 0.46, 0.63, 0.8, 0.98].forEach(function (q, n) {
        var p = along(q), up = n % 2 ? 1 : -1, len = 18 + Math.floor(RBr() * 30);
        for (var k = 0; k < len; k++) br.rect(Math.round(p.x - k), Math.round(p.y + up * k * 0.55), 2, 2, bark);
        var tip = { x: p.x - len, y: p.y + up * len * 0.55, c: tones };
        boughs.push(tip);
        var n2 = season === "winter" ? 6 : 46;
        for (var i4 = 0; i4 < n2; i4++) {
          var a = RBr() * Math.PI * 2, r = Math.sqrt(RBr()) * (14 + 10 * (1 - q));
          br.rect(Math.round(tip.x + Math.cos(a) * r * 1.4), Math.round(tip.y + Math.sin(a) * r * 0.7), season === "winter" ? 2 : 3, season === "winter" ? 1 : 2, tones[Math.floor(RBr() * tones.length)]);
        }
      });
      br.flush();
      [[0.16, 46], [0.4, 92], [0.62, 34]].forEach(function (o, n) {
        var p = along(o[0]), drop = Math.round(o[1] + H * 0.015);
        var c = document.createElement("canvas"); c.className = "sc-chochin sc-swing"; c.setAttribute("aria-hidden", "true");
        var cs = surface(c, 40, drop + 36), red = night(at(hex("#c4472f")), 0.2), rib = mix(red, [0, 0, 0, 255], 0.22), capC = mix(bark, [0, 0, 0, 255], 0.3);
        cs.rect(20, 0, 1, drop, capC);
        if (L < 0.5) dshadow(cs, { x: 16, y: drop + 5, w: 9, h: 11 }, mix(red, tok("lan"), 0.4), { spread: 12, strength: 0.55, gamma: 1.6, seed: n + 5 });
        cs.rect(17, drop, 7, 2, capC);
        [9, 13, 15, 15, 15, 15, 13, 9].forEach(function (ww, row) {
          var yy = drop + 2 + row * 2;
          cs.rect(20 - (ww >> 1), yy, ww, 1, red); cs.rect(20 - (ww >> 1), yy + 1, ww, 1, rib);
          if (L < 0.5 && row > 1 && row < 6) cs.rect(19, yy, 3, 1, mix(red, tok("lan"), 0.65));
        });
        cs.rect(17, drop + 18, 7, 2, capC); cs.rect(20, drop + 20, 1, 7, red);
        cs.flush();
        c.style.left = Math.round(p.x - 20) + "px"; c.style.top = Math.round(p.y + 4) + "px";
        c.style.animationDelay = (-n * 1.3) + "s";
        root.appendChild(c);
      });
    }

    // ---- la barque et sa lanterne, qui dérive sur l'étang
    function boat() {
      if (W < 760 || lakeMaxY - lakeY < 14) return;
      var c = document.createElement("canvas"); c.className = "sc-boat"; c.setAttribute("aria-hidden", "true");
      var bs = surface(c, 34, 24), hull = night(at(hex("#5a3d30")), 0.45), deck = mix(hull, pal.rim, 0.35), man = night(at(hex("#1b2333")), 0.2);
      bs.rect(2, 14, 30, 2, deck); bs.rect(4, 16, 26, 2, hull); bs.rect(7, 18, 20, 2, hull); bs.px(1, 13, deck); bs.px(32, 13, deck); bs.px(0, 12, deck); bs.px(33, 12, deck);
      bs.rect(11, 9, 5, 5, man); bs.rect(12, 6, 3, 3, man); bs.rect(9, 5, 9, 1, man); bs.rect(16, 10, 12, 1, hull);
      bs.rect(25, 5, 1, 9, hull); bs.rect(23, 6, 5, 4, tok("lan"));
      bs.rect(5, 21, 8, 1, mix(pal.water, hull, 0.5)); bs.rect(19, 22, 9, 1, mix(pal.water, hull, 0.5)); bs.rect(23, 21, 4, 1, mix(pal.water, tok("lan"), 0.5));
      bs.flush();
      c.style.top = Math.round(Math.min(lakeMaxY - 20, lakeY + (lakeMaxY - lakeY) * 0.3)) + "px";
      c.style.setProperty("--from", Math.round(W * 0.2) + "px");
      c.style.setProperty("--to", Math.round(W * 0.72) + "px");
      root.appendChild(c);
    }

    // ---- brume : celle du matin (météo), et celle d'un serveur muet, épaisse, qui monte
    function fog(cls, yc, spread, dens, fs) {
      spread = Math.max(4, Math.round(spread));
      var fh = spread * 2, fl = layer("sc-fog " + cls, cw, fh), fc = mix(pal.sky[4], hex("#c3c8d6"), 0.25 + 0.2 * L), w1 = 2 * Math.PI * 3 / TILE, w2 = 2 * Math.PI * 7 / TILE;
      var m = atkMask(cw, fh, function (xq, yq) {
        var v = Math.pow(1 - Math.abs(yq - spread) / spread, 1.5);
        return dens * v * (0.45 + 0.55 * (0.5 + 0.5 * Math.sin(xq * w1 + fs)) * (0.5 + 0.5 * Math.sin(xq * w2 + fs * 2 + yq * 0.09)));
      });
      for (var q = 0; q < m.length; q++) if (m[q]) fl.px(q % cw, Math.floor(q / cw), fc);
      fl.flush();
      fl.canvas.style.top = Math.round(yc - spread) + "px";
      fl.canvas.style.setProperty("--tile", TILE + "px");
    }
    var fogDays = Math.min(7, st.fog || 0);
    if (fogDays > 0) {
      fog("", lakeY - 2, H * (0.03 + 0.012 * fogDays), Math.min(0.85, 0.38 + 0.07 * fogDays), 1.3);
      fog("sc-fog-slow", H * RS[1][0] - fogDays * H * 0.01, H * (0.02 + 0.008 * fogDays), Math.min(0.7, 0.25 + 0.06 * fogDays), 4.1);
    } else if (weather === "mist") {
      fog("", lakeY, H * 0.045, 0.5, 2.2);
      fog("sc-fog-slow", H * RS[0][0] + H * 0.02, H * 0.035, 0.32, 5.3);
    }

    // ---- pluie, neige : une tuile qui tombe en boucle
    function precip(cls, size, n, draw) {
      var c = document.createElement("canvas"), s = surface(c, size, size);
      var Rq = rng(n * 7 + size);
      for (var q = 0; q < n; q++) draw(s, Math.floor(Rq() * size), Math.floor(Rq() * size), Rq);
      s.flush();
      var d = document.createElement("div");
      d.className = "sc-precip " + cls; d.setAttribute("aria-hidden", "true");
      d.style.backgroundImage = "url(" + c.toDataURL() + ")";
      d.style.backgroundSize = size + "px " + size + "px";
      d.style.setProperty("--size", size + "px");
      root.appendChild(d);
    }
    if (weather === "rain") {
      var rc = at(mix(hex("#aabbdd"), pal.sky[2], 0.35 - 0.2 * L)), rc2 = mix(rc, pal.sky[2], 0.4);
      precip("sc-rain", 160, 46, function (s, x1, y1) { for (var q = 0; q < 5; q++) s.px(x1 + Math.floor(q / 3), y1 + q, rc); });
      precip("sc-rain sc-rain-far", 120, 60, function (s, x1, y1) { for (var q = 0; q < 3; q++) s.px(x1, y1 + q, rc2); });
    } else if (weather === "snow") {
      var sc1 = at(hex("#e6e9f2")), sc2 = mix(sc1, pal.sky[2], 0.45);
      precip("sc-snow", 200, 34, function (s, x1, y1, Rq) { s.rect(x1, y1, Rq() < 0.3 ? 2 : 1, Rq() < 0.3 ? 2 : 1, sc1); });
      precip("sc-snow sc-snow-far", 140, 50, function (s, x1, y1) { s.px(x1, y1, sc2); });
    }

    // ---- lucioles : seulement pendant une collecte
    if (st.running) {
      var RL = rng(13);
      for (i = 0; i < 16; i++) {
        var f = document.createElement("i");
        f.className = "sc-fly";
        f.style.left = Math.round(RL() * W) + "px";
        f.style.top = Math.round(H * (RS[0][0] - 0.02) + RL() * (lakeY - H * RS[0][0] + 10)) + "px";
        f.style.animationDuration = (3 + Math.round(RL() * 4)) + "s";
        f.style.animationDelay = (-RL() * 6).toFixed(1) + "s";
        root.appendChild(f);
      }
    }

    // ---- la vie du pré
    if (still()) return;
    function alive() { return root._gen === gen && root.isConnected; }
    function sprite(cls, w, h, draw) {
      var c = document.createElement("canvas"); c.className = "sc-sp " + (cls || ""); c.setAttribute("aria-hidden", "true");
      var s = surface(c, w, h); draw(s); s.flush(); root.appendChild(c); return c;
    }
    function move(el, frames, dur, done) {
      if (!el.animate) { el.remove(); return; }
      var dist = 0;
      for (var q = 1; q < frames.length; q++) dist += Math.abs(frames[q][0] - frames[q - 1][0]) + Math.abs(frames[q][1] - frames[q - 1][1]);
      var an = el.animate(frames.map(function (p) { return { transform: "translate(" + Math.round(p[0]) + "px," + Math.round(p[1]) + "px)" }; }),
        { duration: dur, easing: "steps(" + Math.max(2, Math.round(dist / Math.max(frames.length - 1, 1))) + ")", fill: "forwards" });
      an.onfinish = function () { if (done) done(); else el.remove(); };
    }
    var ink = night(at(hex("#1b2333")), 0.2);
    // oiseaux le jour, chauves-souris la nuit : deux images qui alternent
    function flock(bat) {
      var n = bat ? 1 + Math.floor(Math.random() * 2) : 1 + Math.floor(Math.random() * 5), dir = Math.random() < 0.5 ? 1 : -1;
      var y0 = Math.round(H * (0.06 + Math.random() * (RS[0][0] - 0.2))), speed = bat ? 70 : 30 + Math.random() * 20;
      for (var q = 0; q < n; q++) {
        var wrap = document.createElement("div"); wrap.className = "sc-flock"; wrap.setAttribute("aria-hidden", "true");
        root.appendChild(wrap);
        var up = sprite("sc-wing-a", 5, 3, function (s) { s.px(0, 0, ink); s.px(1, 1, ink); s.px(2, 2, ink); s.px(3, 1, ink); s.px(4, 0, ink); });
        var dn = sprite("sc-wing-b", 5, 3, function (s) { s.px(0, 2, ink); s.px(1, 1, ink); s.px(2, 1, ink); s.px(3, 1, ink); s.px(4, 2, ink); });
        wrap.appendChild(up); wrap.appendChild(dn);
        var dx = q * 9 * -dir + Math.round(Math.random() * 4), dy = (q % 2 ? 1 : -1) * Math.ceil(q / 2) * 5;
        var xa = dir > 0 ? -20 + dx : W + 20 + dx, xb = dir > 0 ? W + 40 + dx : -40 + dx, frames = [[xa, y0 + dy]];
        if (bat) for (var z = 1; z < 6; z++) frames.push([xa + (xb - xa) * z / 6, y0 + dy + (Math.random() - 0.5) * 30]);
        frames.push([xb, y0 + dy - (bat ? 0 : 12)]);
        move(wrap, frames, Math.abs(xb - xa) / speed * 1000);
      }
    }
    // la grue : une faille vient d'être éteinte, le jour
    function crane() {
      var wrap = document.createElement("div"); wrap.className = "sc-flock sc-crane"; wrap.setAttribute("aria-hidden", "true"); root.appendChild(wrap);
      var wc = night(at(hex("#e6e9f2")), 0.3), red = at(hex("#c4472f"));
      [function (s) { s.rect(0, 2, 5, 1, wc); s.rect(5, 1, 4, 1, wc); s.rect(9, 2, 5, 1, wc); s.rect(5, 2, 4, 1, wc); s.px(14, 2, red); }, function (s) { s.rect(0, 0, 3, 1, wc); s.rect(3, 1, 3, 1, wc); s.rect(5, 2, 4, 1, wc); s.rect(9, 1, 3, 1, wc); s.rect(12, 0, 2, 1, wc); s.px(14, 2, red); }]
        .forEach(function (dr, q) { wrap.appendChild(sprite(q ? "sc-wing-b" : "sc-wing-a", 16, 4, dr)); });
      var y1 = Math.round(H * 0.12);
      move(wrap, [[-30, y1 + 30], [W * 0.5, y1], [W + 30, y1 + 10]], W / 45 * 1000);
    }
    // grenouilles : sur les nénuphars, elles sautent de l'un à l'autre
    var frogs = [];
    if ((season === "spring" || season === "summer") && pads.length > 1) {
      var fgc = night(at(hex("#6fa15a")), 0.45), eye = night(at(hex("#c9d97a")), 0.4);
      [0, 2].forEach(function (pi) {
        if (!pads[pi]) return;
        var fr = sprite("sc-frog", 5, 3, function (s) { s.px(1, 0, eye); s.px(3, 0, eye); s.rect(0, 1, 5, 1, fgc); s.px(0, 2, fgc); s.rect(2, 2, 1, 1, fgc); s.px(4, 2, fgc); });
        fr.style.transform = "translate(" + (pads[pi].x - 2) + "px," + (pads[pi].y - 3) + "px)";
        frogs.push({ el: fr, pad: pi });
      });
    }
    function jump() {
      var f = frogs[Math.floor(Math.random() * frogs.length)];
      var free = pads.map(function (p, n) { return n; }).filter(function (n) { return !frogs.some(function (g) { return g.pad === n; }); });
      if (!f || !free.length) return;
      var to = free[Math.floor(Math.random() * free.length)], a = pads[f.pad], b = pads[to];
      var ax = a.x - 2, ay = a.y - 3, bx2 = b.x - 2, by2 = b.y - 3, hgt = 6 + Math.abs(bx2 - ax) * 0.2;
      f.pad = to;
      move(f.el, [[ax, ay], [(ax + bx2) / 2, Math.min(ay, by2) - hgt], [bx2, by2]], 420, function () {
        f.el.getAnimations().forEach(function (an) { an.cancel(); });
        f.el.style.transform = "translate(" + bx2 + "px," + by2 + "px)";
        ripple(b.x, b.y + 2);
      });
    }
    // un rond dans l'eau : quatre images
    function ripple(cx2, cy2) {
      var c = document.createElement("canvas"); c.className = "sc-sp"; c.setAttribute("aria-hidden", "true");
      var s = surface(c, 15, 3), rcol = mix(pal.water, mix(pal.sky[4], hex("#ffffff"), 0.3), 0.6), fI = 0;
      c.style.transform = "translate(" + (cx2 - 7) + "px," + (cy2 - 1) + "px)";
      root.appendChild(c);
      (function step() {
        if (!alive() || fI > 4) { c.remove(); return; }
        s.img.data.fill(0);
        if (fI === 0) s.px(7, 1, rcol);
        else if (fI === 1) s.rect(5, 1, 5, 1, rcol);
        else if (fI === 2) { s.rect(3, 0, 3, 1, rcol); s.rect(9, 0, 3, 1, rcol); s.rect(3, 2, 3, 1, rcol); s.rect(9, 2, 3, 1, rcol); }
        else if (fI === 3) { s.rect(1, 1, 2, 1, rcol); s.rect(12, 1, 2, 1, rcol); }
        s.flush(); fI++;
        setTimeout(step, 140);
      })();
    }
    // pétales au printemps, feuilles en automne : ils tombent de l'arbre vers l'eau
    function petal() {
      var from = boughs.length && Math.random() < 0.6 ? boughs[Math.floor(Math.random() * boughs.length)] : null;
      if (from) {
        var pc3 = from.c[Math.floor(Math.random() * from.c.length)];
        var p3 = sprite("", 3, 2, function (s) { s.rect(0, 0, 2, 1, pc3); s.rect(1, 1, 2, 1, pc3); });
        var path = [[from.x, from.y]];
        for (var h = 1; h <= 8; h++) path.push([from.x - h * 22 + (h % 2 ? 16 : -16), from.y + (lakeY - from.y) * h / 8]);
        move(p3, path, 14000 + Math.random() * 6000);
        return;
      }
      if (!tree) return;
      var pc2 = tree.c[Math.floor(Math.random() * tree.c.length)];
      var el = sprite("", 2, 1, function (s) { s.rect(0, 0, 2, 1, pc2); });
      var sx2 = tree.x + (Math.random() - 0.3) * tree.rx * 1.4, sy2 = tree.y + Math.random() * tree.ry, ex = sx2 + 60 + Math.random() * 140, ey = lakeY + 2 + Math.random() * Math.min(20, lakeH - 2);
      var frames = [[sx2, sy2]];
      for (var z = 1; z <= 5; z++) frames.push([sx2 + (ex - sx2) * z / 5 + (z % 2 ? 6 : -6), sy2 + (ey - sy2) * z / 5]);
      move(el, frames, 6000 + Math.random() * 4000);
    }
    // les carpes : deux ou trois, qui traversent l'étang à leur rythme
    var koiC = [[night(at(hex("#e8823c")), 0.25), night(at(hex("#f1e7da")), 0.25)], [night(at(hex("#f1e7da")), 0.25), night(at(hex("#c4472f")), 0.25)]], koiOut = 0;
    function koi() {
      if (lakeMaxY - lakeY < 14) return;
      var dir = Math.random() < 0.5 ? 1 : -1, t3 = koiC[Math.random() < 0.6 ? 0 : 1];
      var el = sprite("sc-koi", 9, 5, function (s) {
        var f = function (x, y, w, c) { s.rect(dir > 0 ? x : 9 - x - w, y, w, 1, c); };
        f(3, 0, 2, t3[0]); f(2, 1, 6, t3[0]); f(0, 2, 8, t3[0]); f(8, 2, 1, t3[1]); f(2, 3, 6, t3[0]); f(4, 1, 2, t3[1]); f(5, 3, 2, t3[1]); f(0, 1, 1, t3[0]); f(0, 3, 1, t3[0]);
      });
      var yk = lakeY + 6 + Math.random() * Math.max(2, lakeMaxY - lakeY - 12), xa = W * (dir > 0 ? 0.24 : 0.76), span = W * (0.1 + Math.random() * 0.24) * dir;
      var frames = [[xa, yk]];
      for (var z = 1; z <= 6; z++) frames.push([xa + span * z / 6, yk + (z % 2 ? 3 : -3)]);
      koiOut++;
      move(el, frames, Math.abs(span) / 18 * 1000, function () { koiOut--; el.remove(); ripple(Math.round(xa + span) + 4, Math.round(yk) + 2); });
    }
    koi();
    function randomRipple() {
      for (var tries = 0; tries < 6; tries++) {
        var rx2 = Math.round(W * (0.2 + Math.random() * 0.6)), ry2 = Math.round(lakeY + 3 + Math.random() * Math.max(2, lakeMaxY - lakeY - 4));
        if (bank[rx2] > ry2) { ripple(rx2, ry2); return; }
      }
    }
    if (st.star && L >= 0.35) crane();
    var day2 = L >= 0.35;
    (function life() {
      if (!alive()) return;
      if (!document.hidden && !still()) {
        var r = Math.random();
        if (!wet && day2 && r < 0.09) flock(false);
        if (!wet && L < 0.2 && r > 0.975) flock(true);
        if (frogs.length && Math.random() < 0.12) jump();
        if (Math.random() < (weather === "rain" ? 0.9 : 0.2)) randomRipple();
        if (season !== "winter" && !wet && Math.random() < (season === "summer" ? 0.12 : 0.35)) petal();
        if (!wet && koiOut < 3 && Math.random() < 0.18) koi();
      }
      setTimeout(life, weather === "rain" ? 500 : 1500);
    })();
    // étoile filante : la nuit, une seule fois, en 10 pas, quand une faille vient d'être éteinte
    if (st.star && L < 0.35) {
      var scs = layer("sc-star"), sxs = Math.round(W * 0.2 + hash(st.starSeed || 1) * W * 0.5), sys = Math.round(H * 0.08);
      var pos = 0, col = hex("#E6E9F2"), tail = hex("#8E95AA");
      (function step() {
        if (pos > 10 || !alive()) { scs.canvas.remove(); return; }
        scs.img.data.fill(0);
        var hx = sxs + pos * 9, hy = sys + pos * 9;
        for (var tl = 1; tl < 12; tl++) scs.px(hx - tl, hy - tl, tail);
        scs.rect(hx, hy, 2, 2, col);
        scs.flush(); pos++;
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
  window.Atlas = { render: renderAll, sober: sober, scene: scene, metaSquares: metaSquares, atkLevels: atkLevels, agrad: agrad, still: still, tok: tok };
})();
