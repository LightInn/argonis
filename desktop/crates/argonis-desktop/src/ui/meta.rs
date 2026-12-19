//! Les metasquares d'Atlas : des rectangles aux angles vifs qui fusionnent avec leurs voisins
//! proches par un pont tramé (voir `desktop/docs/theme-atlas.md`, § 6).
//!
//! 1. Chaque rectangle donne une distance signée exacte ; ceux d'un même groupe s'unissent par
//!    une union lisse polynomiale de portée `k` (deux formes à moins de `k / 2` se rejoignent).
//! 2. Le résultat est recoupé par une fermeture morphologique de l'union exacte, de rayon
//!    `k / 2` : les angles saillants restent exacts, seuls les ponts et les angles rentrants se
//!    remplissent.
//! 3. Les pixels de fusion ont une densité (profondeur dans la fusion et proximité d'une forme),
//!    tramée par diffusion d'erreur Atkinson. Les formes elles-mêmes sont pleines.
//! 4. Entre deux couleurs, le passage suit un front droit (distance de Tchebychev), large de
//!    `blend` px ou de tout le pont, tramé de la même façon.
//! 5. Une ombre facultative : le masque décalé, tramé au quart.
//!
//! Le calcul se fait sur le processeur, en pixels physiques (une case = un pixel de l'écran),
//! puis l'image est posée comme texture filtrée au plus proche. Les images sont gardées en cache
//! selon leur contenu : une scène qui ne change pas ne se recalcule pas.

#![expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    reason = "noyau pixel : grilles de taille connue indexées par (x, y), et conversions \
              entre coordonnées entières et flottantes bornées par la taille de l'image ; \
              les noms courts (x, y, w, h, k) sont ceux des formules"
)]

use std::collections::BTreeMap;
use std::hash::{Hash as _, Hasher as _};
use std::sync::Mutex;

use eframe::egui::{self, Color32, ColorImage, Rect, TextureHandle, TextureOptions, Vec2};

/// Un rectangle de la scène, en points, relatif au coin de la scène
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sq {
    pub rect: Rect,
    pub fill: Color32,
    /// Seules les formes d'un même groupe fusionnent
    pub group: u32,
}

impl Sq {
    pub const fn new(rect: Rect, fill: Color32, group: u32) -> Self {
        Self { rect, fill, group }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Shadow {
    pub dx: f32,
    pub dy: f32,
    pub color: Color32,
    /// Densité de la trame (0..1)
    pub level: f32,
}

impl Default for Shadow {
    fn default() -> Self {
        Self { dx: 0.0, dy: 10.0, color: Color32::from_black_alpha(150), level: 0.25 }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Opts {
    /// Portée de la fusion, en points
    pub k: f32,
    /// Largeur du passage entre deux couleurs, en points (0 : pas de passage)
    pub blend: f32,
    pub shadow: Option<Shadow>,
}

impl Default for Opts {
    fn default() -> Self {
        Self { k: 28.0, blend: 18.0, shadow: None }
    }
}

// ---- Distance euclidienne exacte (Felzenszwalb et Huttenlocher), au carré

#[expect(
    clippy::while_float,
    reason = "z est borné par la sentinelle INF : la boucle s'arrête toujours sur la dernière parabole"
)]
fn edt(grid: &[bool], w: usize, h: usize) -> Vec<f64> {
    const INF: f64 = 1e12;
    let mut d: Vec<f64> = grid.iter().map(|&g| if g { 0.0 } else { INF }).collect();
    let n = w.max(h);
    let mut f = vec![0.0f64; n];
    let mut z = vec![0.0f64; n + 1];
    let mut v = vec![0usize; n];
    let mut out = vec![0.0f64; n];
    let mut pass = |len: usize, f: &mut [f64], out: &mut [f64]| {
        let mut k = 0usize;
        v[0] = 0;
        z[0] = -INF;
        z[1] = INF;
        for q in 1..len {
            let qf = q as f64;
            let mut s;
            loop {
                let vk = v[k] as f64;
                s = ((f[q] + qf * qf) - (f[v[k]] + vk * vk)) / (2.0 * qf - 2.0 * vk);
                if s <= z[k] && k > 0 {
                    k -= 1;
                } else {
                    break;
                }
            }
            k += 1;
            v[k] = q;
            z[k] = s;
            z[k + 1] = INF;
        }
        k = 0;
        for (q, o) in out.iter_mut().enumerate().take(len) {
            while z[k + 1] < q as f64 {
                k += 1;
            }
            let dq = q as f64 - v[k] as f64;
            *o = dq * dq + f[v[k]];
        }
    };
    for x in 0..w {
        for y in 0..h {
            f[y] = d[y * w + x];
        }
        pass(h, &mut f, &mut out);
        for y in 0..h {
            d[y * w + x] = out[y];
        }
    }
    for y in 0..h {
        f[..w].copy_from_slice(&d[y * w..y * w + w]);
        pass(w, &mut f, &mut out);
        d[y * w..y * w + w].copy_from_slice(&out[..w]);
    }
    d
}

// ---- Trame Atkinson : densité 0..1 (négative = hors trame) → cases allumées

pub fn atkinson(dens: &[f32], w: usize, h: usize) -> Vec<bool> {
    const KER: [(i32, i32); 6] = [(1, 0), (2, 0), (-1, 1), (0, 1), (1, 1), (0, 2)];
    let mut on = vec![false; w * h];
    let mut e = vec![0.0f32; w * h];
    for y in 0..h {
        for x in 0..w {
            let j = y * w + x;
            if dens[j] < 0.0 {
                continue;
            }
            let v = dens[j] + e[j];
            let o = v >= 0.5;
            on[j] = o;
            let err = (v - if o { 1.0 } else { 0.0 }) / 8.0;
            for k in KER.iter().filter_map(|&d| neighbour((x, y), d, (w, h))) {
                if dens[k] >= 0.0 {
                    e[k] += err;
                }
            }
        }
    }
    on
}

/// L'index de la case voisine de (x, y) au décalage d, si elle est dans la grille w × h
fn neighbour((x, y): (usize, usize), (dx, dy): (i32, i32), (w, h): (usize, usize)) -> Option<usize> {
    let (xx, yy) = (x as i32 + dx, y as i32 + dy);
    (xx >= 0 && (xx as usize) < w && (yy as usize) < h).then(|| yy as usize * w + xx as usize)
}

/// Les rectangles en pixels de la grille (déjà décalés de la marge)
#[derive(Clone, Copy)]
struct R {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    fill: Color32,
}

impl R {
    fn cheb(&self, px: f32, py: f32) -> f32 {
        ((px - self.x - self.w / 2.0).abs() - self.w / 2.0).max((py - self.y - self.h / 2.0).abs() - self.h / 2.0)
    }
}

/// Calcule une scène de `size` points à l'échelle `scale` (pixels par point). Renvoie l'image,
/// transparente hors des formes et de l'ombre.
pub fn render(size: Vec2, squares: &[Sq], o: &Opts, scale: f32) -> ColorImage {
    let g = Grid::new(size, squares, o, scale);
    let mut owner = vec![-1i32; g.cw * g.ch];
    let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, q) in squares.iter().enumerate() {
        groups.entry(q.group).or_default().push(i);
    }
    for idx in groups.values() {
        g.fuse(idx, &mut owner);
    }
    g.paint(&owner, o.shadow, scale)
}

/// La grille de calcul : l'image et sa marge (la portée de la fusion), en pixels
struct Grid {
    /// Portée de la fusion
    k: f32,
    /// Largeur du passage entre deux couleurs
    blend: f32,
    pad: usize,
    /// Taille de l'image
    ow: usize,
    oh: usize,
    /// Taille de la grille, marge comprise
    cw: usize,
    ch: usize,
    rects: Vec<R>,
}

/// La boîte d'un groupe dans la grille : son coin et sa taille
#[derive(Clone, Copy)]
struct Area {
    gx: usize,
    gy: usize,
    lw: usize,
    lh: usize,
}

/// Les distances d'un groupe, case par case : l'union lisse, la forme la plus proche et la plus
/// proche d'une autre couleur (de quoi tramer le passage de l'une à l'autre)
struct Field {
    dist: Vec<f32>,
    raw: Vec<f32>,
    arg: Vec<i32>,
    raw2: Vec<f32>,
    arg2: Vec<i32>,
}

impl Field {
    fn new(n: usize) -> Self {
        Self { dist: vec![1e9; n], raw: vec![1e9; n], arg: vec![-1; n], raw2: vec![1e9; n], arg2: vec![-1; n] }
    }

    /// Tient compte de la forme `i`, à la distance `d` de la case `j`
    fn nearest(&mut self, j: usize, d: f32, i: usize, rects: &[R]) {
        let fill = rects[i].fill;
        let ii = i as i32;
        let other = |a: i32| a >= 0 && rects[a as usize].fill != fill;
        if d < self.raw[j] {
            if other(self.arg[j]) {
                self.raw2[j] = self.raw[j];
                self.arg2[j] = self.arg[j];
            } else if self.arg2[j] >= 0 && !other(self.arg2[j]) {
                self.raw2[j] = 1e9;
                self.arg2[j] = -1;
            }
            self.raw[j] = d;
            self.arg[j] = ii;
        } else if other(self.arg[j]) && d < self.raw2[j] {
            self.raw2[j] = d;
            self.arg2[j] = ii;
        }
    }
}

impl Grid {
    fn new(size: Vec2, squares: &[Sq], o: &Opts, scale: f32) -> Self {
        let k = (o.k * scale).max(1.0);
        let pad = k.ceil() as usize + 2;
        let ow = (size.x * scale).ceil().max(1.0) as usize;
        let oh = (size.y * scale).ceil().max(1.0) as usize;
        let off = pad as f32;
        let rects = squares
            .iter()
            .map(|q| R {
                x: (q.rect.left() * scale).round() + off,
                y: (q.rect.top() * scale).round() + off,
                w: (q.rect.width() * scale).round().max(1.0),
                h: (q.rect.height() * scale).round().max(1.0),
                fill: q.fill,
            })
            .collect();
        Self { k, blend: o.blend * scale, pad, ow, oh, cw: ow + 2 * pad, ch: oh + 2 * pad, rects }
    }

    /// Chaque groupe ne calcule que sa boîte (ses formes et la portée de la fusion)
    fn area(&self, idx: &[usize]) -> Option<Area> {
        let k = self.k;
        let (mut bx0, mut by0, mut bx1, mut by1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
        for &i in idx {
            let q = self.rects[i];
            bx0 = bx0.min(q.x - k);
            by0 = by0.min(q.y - k);
            bx1 = bx1.max(q.x + q.w + k);
            by1 = by1.max(q.y + q.h + k);
        }
        let gx = bx0.floor().max(0.0) as usize;
        let gy = by0.floor().max(0.0) as usize;
        let lw = ((bx1.ceil() as usize + 1).min(self.cw)).saturating_sub(gx);
        let lh = ((by1.ceil() as usize + 1).min(self.ch)).saturating_sub(gy);
        (lw > 0 && lh > 0).then_some(Area { gx, gy, lw, lh })
    }

    /// Fusionne un groupe et inscrit dans `owner` la forme qui colore chaque case
    fn fuse(&self, idx: &[usize], owner: &mut [i32]) {
        let Some(b) = self.area(idx) else { return };
        let mut f = Field::new(b.lw * b.lh);
        for &i in idx {
            self.distances(i, b, &mut f);
        }
        let filled = self.fillets(&f, b);
        let swap = atkinson(&self.front(&f, b, &filled), b.lw, b.lh);
        for (j, _) in filled.iter().enumerate().filter(|(_, on)| **on) {
            let gj = (b.gy + j / b.lw) * self.cw + b.gx + j % b.lw;
            owner[gj] = if swap[j] { f.arg2[j] } else { f.arg[j] };
        }
    }

    /// La distance signée de la forme `i` sur sa boîte, unie aux autres par l'union lisse
    fn distances(&self, i: usize, b: Area, f: &mut Field) {
        let (k, q) = (self.k, self.rects[i]);
        let (hw, hh) = (q.w / 2.0, q.h / 2.0);
        let (cx, cy) = (q.x + hw, q.y + hh);
        let x0 = ((q.x - k).floor().max(b.gx as f32)) as usize;
        let x1 = ((q.x + q.w + k).ceil() as usize).min(b.gx + b.lw - 1);
        let y0 = ((q.y - k).floor().max(b.gy as f32)) as usize;
        let y1 = ((q.y + q.h + k).ceil() as usize).min(b.gy + b.lh - 1);
        for y in y0..=y1 {
            for x in x0..=x1 {
                let qx = (x as f32 + 0.5 - cx).abs() - hw;
                let qy = (y as f32 + 0.5 - cy).abs() - hh;
                let d = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0);
                let j = (y - b.gy) * b.lw + (x - b.gx);
                let a = f.dist[j];
                let hk = (k - (a - d).abs()).max(0.0) / k;
                f.dist[j] = a.min(d) - hk * hk * k * 0.25;
                f.nearest(j, d, i, &self.rects);
            }
        }
    }

    /// Les congés : l'union exacte, plus les cases que la trame allume dans la fermeture
    fn fillets(&self, f: &Field, b: Area) -> Vec<bool> {
        let (k, ln) = (self.k, b.lw * b.lh);
        let in_u: Vec<bool> = f.raw.iter().map(|&r| r <= 0.0).collect();
        let r = k * 0.5;
        let r2 = f64::from(r * r);
        let d1 = edt(&in_u, b.lw, b.lh);
        let out_d: Vec<bool> = d1.iter().map(|&d| d >= r2).collect();
        let d2 = edt(&out_d, b.lw, b.lh);
        let mut dens = vec![-1.0f32; ln];
        for j in 0..ln {
            if f.arg[j] < 0 || in_u[j] || f.dist[j] > 0.0 || d2[j] < r2 {
                continue;
            }
            let dep = (-f.dist[j] / (k * 0.25)).min(1.0);
            if dep >= 0.04 {
                let near = 1.0 - f.raw[j] / (f.raw[j] - f.dist[j] + 1e-6);
                dens[j] = dep * 0.45 + near * 0.55;
            }
        }
        let on = atkinson(&dens, b.lw, b.lh);
        (0..ln).map(|j| in_u[j] || on[j]).collect()
    }

    /// Deux couleurs : un front droit centré sur la jonction, large de `blend` ou du pont
    fn front(&self, f: &Field, b: Area, filled: &[bool]) -> Vec<f32> {
        let ln = b.lw * b.lh;
        let mut mix = vec![-1.0f32; ln];
        if self.blend <= 0.0 {
            return mix;
        }
        for j in 0..ln {
            if !filled[j] || f.arg2[j] < 0 || f.raw2[j] >= 1e8 {
                continue;
            }
            let px = (b.gx + j % b.lw) as f32 + 0.5;
            let py = (b.gy + j / b.lw) as f32 + 0.5;
            let p = self.rects[f.arg[j] as usize];
            let q = self.rects[f.arg2[j] as usize];
            let gap_x = (q.x - (p.x + p.w)).max(p.x - (q.x + q.w));
            let gap_y = (q.y - (p.y + p.h)).max(p.y - (q.y + q.h));
            let g = gap_x.max(gap_y).max(0.0);
            let t = 0.5 + (p.cheb(px, py) - q.cheb(px, py)) / (2.0 * self.blend.max(g));
            if t > 0.0 {
                mix[j] = t.min(1.0);
            }
        }
        mix
    }

    /// L'image : l'ombre éventuelle, puis les formes
    fn paint(&self, owner: &[i32], shadow: Option<Shadow>, scale: f32) -> ColorImage {
        let (ow, oh, pad, cw) = (self.ow, self.oh, self.pad, self.cw);
        let mut img = ColorImage::filled([ow, oh], Color32::TRANSPARENT);
        if let Some(sd) = shadow {
            let son = atkinson(&self.shadow(owner, sd, scale), ow, oh);
            for (p, s) in img.pixels_mut().iter_mut().zip(son) {
                if s {
                    *p = sd.color;
                }
            }
        }
        for y in 0..oh {
            for x in 0..ow {
                let i = owner[(y + pad) * cw + x + pad];
                if i >= 0 {
                    img.pixels_mut()[y * ow + x] = self.rects[i as usize].fill;
                }
            }
        }
        img
    }

    /// L'ombre : le masque décalé, hors des formes, à la densité `level`
    fn shadow(&self, owner: &[i32], sd: Shadow, scale: f32) -> Vec<f32> {
        let (ow, oh, pad, cw, ch) = (self.ow, self.oh, self.pad, self.cw, self.ch);
        let (sx, sy) = ((sd.dx * scale).round() as isize, (sd.dy * scale).round() as isize);
        let mut sdens = vec![-1.0f32; ow * oh];
        for y in 0..oh {
            for x in 0..ow {
                let (tx, ty) = (x + pad, y + pad);
                let (fx, fy) = (tx as isize - sx, ty as isize - sy);
                if fx < 0 || fy < 0 || fx as usize >= cw || fy as usize >= ch {
                    continue;
                }
                if owner[fy as usize * cw + fx as usize] >= 0 && owner[ty * cw + tx] < 0 {
                    sdens[y * ow + x] = sd.level;
                }
            }
        }
        sdens
    }
}

// ---- Cache des textures

struct Entry {
    key: u64,
    tex: TextureHandle,
    used: u64,
}

static CACHE: Mutex<Vec<Entry>> = Mutex::new(Vec::new());
const CACHE_MAX: usize = 96;

fn key(size: Vec2, squares: &[Sq], o: &Opts, scale: f32, salt: u32) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let f = |h: &mut std::collections::hash_map::DefaultHasher, v: f32| v.to_bits().hash(h);
    salt.hash(&mut h);
    f(&mut h, size.x);
    f(&mut h, size.y);
    f(&mut h, scale);
    f(&mut h, o.k);
    f(&mut h, o.blend);
    if let Some(s) = o.shadow {
        f(&mut h, s.dx);
        f(&mut h, s.dy);
        f(&mut h, s.level);
        s.color.to_array().hash(&mut h);
    }
    for q in squares {
        for v in [q.rect.min.x, q.rect.min.y, q.rect.max.x, q.rect.max.y] {
            f(&mut h, v);
        }
        q.fill.to_array().hash(&mut h);
        q.group.hash(&mut h);
    }
    h.finish()
}

/// Une texture tirée du cache, ou calculée par `make` puis gardée.
pub fn cached(ctx: &egui::Context, key: u64, make: impl FnOnce() -> ColorImage) -> TextureHandle {
    let frame = ctx.cumulative_frame_nr();
    let mut c = CACHE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(e) = c.iter_mut().find(|e| e.key == key) {
        e.used = frame;
        return e.tex.clone();
    }
    let tex = ctx.load_texture(format!("atlas-{key:x}"), make(), TextureOptions::NEAREST);
    if c.len() >= CACHE_MAX
        && let Some(old) = c.iter().enumerate().min_by_key(|(_, e)| e.used).map(|(i, _)| i)
    {
        c.swap_remove(old);
    }
    c.push(Entry { key, tex: tex.clone(), used: frame });
    tex
}

/// Peint une scène de metasquares dans `area` (les rectangles sont relatifs à son coin).
pub fn paint(ui: &egui::Ui, area: Rect, squares: &[Sq], o: &Opts) {
    if !ui.is_rect_visible(area) || squares.is_empty() {
        return;
    }
    let ctx = ui.ctx();
    let scale = ctx.pixels_per_point();
    // Le coin calé sur un pixel : une case de la trame = un pixel de l'écran
    let min = egui::pos2((area.min.x * scale).round() / scale, (area.min.y * scale).round() / scale);
    let size = area.size();
    let tex = cached(ctx, key(size, squares, o, scale, 0), || render(size, squares, o, scale));
    let px = tex.resolution_vec2() / scale;
    ui.painter().image(
        tex.id(),
        Rect::from_min_size(min, px),
        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        Color32::WHITE.gamma_multiply(ui.opacity()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sq(x: f32, y: f32, w: f32, h: f32, fill: Color32) -> Sq {
        Sq::new(Rect::from_min_size(egui::pos2(x, y), Vec2::new(w, h)), fill, 0)
    }

    fn at(img: &ColorImage, x: usize, y: usize) -> Color32 {
        img.pixels()[y * img.width() + x]
    }

    #[test]
    fn une_forme_seule_reste_un_rectangle_exact() {
        let mut img = render(Vec2::new(60.0, 60.0), &[sq(10.0, 10.0, 30.0, 20.0, Color32::RED)], &Opts::default(), 1.0);
        for y in 0..60 {
            for x in 0..60 {
                let inside = (10..40).contains(&x) && (10..30).contains(&y);
                assert_eq!(at(&img, x, y) == Color32::RED, inside, "({x}, {y})");
            }
        }
    }

    #[test]
    fn deux_formes_proches_se_rejoignent_par_un_pont_trame() {
        let o = Opts { k: 24.0, ..Default::default() };
        let mut img = render(
            Vec2::new(100.0, 40.0),
            &[sq(10.0, 10.0, 30.0, 20.0, Color32::RED), sq(48.0, 10.0, 30.0, 20.0, Color32::RED)],
            &o,
            1.0,
        );
        // Entre les deux, au milieu : au moins une case allumée sur la colonne du pont
        let lit = (10..30).filter(|&y| at(&img, 44, y) != Color32::TRANSPARENT).count();
        assert!(lit > 0 && lit < 20, "pont tramé, ni vide ni plein : {lit}");
        // Les angles saillants restent vifs
        assert_eq!(at(&img, 9, 9), Color32::TRANSPARENT);
        assert_eq!(at(&img, 10, 10), Color32::RED);
    }

    #[test]
    fn deux_formes_lointaines_ne_fusionnent_pas() {
        let o = Opts { k: 12.0, ..Default::default() };
        let mut img = render(
            Vec2::new(120.0, 40.0),
            &[sq(10.0, 10.0, 30.0, 20.0, Color32::RED), sq(70.0, 10.0, 30.0, 20.0, Color32::RED)],
            &o,
            1.0,
        );
        assert!((40..70).all(|x| (0..40).all(|y| at(&img, x, y) == Color32::TRANSPARENT)));
    }

    #[test]
    fn le_passage_de_couleur_reste_pres_de_la_jonction() {
        let o = Opts { k: 20.0, blend: 8.0, shadow: None };
        let mut img = render(
            Vec2::new(100.0, 40.0),
            &[sq(10.0, 10.0, 40.0, 20.0, Color32::RED), sq(50.0, 10.0, 40.0, 20.0, Color32::BLUE)],
            &o,
            1.0,
        );
        // Loin de la jonction, chaque forme garde sa couleur
        assert!((10..30).all(|y| at(&img, 20, y) == Color32::RED));
        assert!((10..30).all(|y| at(&img, 80, y) == Color32::BLUE));
        // Près de la jonction, les deux couleurs se mêlent
        let blue_left = (10..30).filter(|&y| at(&img, 48, y) == Color32::BLUE).count();
        assert!(blue_left > 0, "la couleur voisine entre un peu");
    }
}
