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
            for (dx, dy) in KER {
                let (xx, yy) = (x as i32 + dx, y as i32 + dy);
                if xx >= 0 && (xx as usize) < w && (yy as usize) < h {
                    let k = yy as usize * w + xx as usize;
                    if dens[k] >= 0.0 {
                        e[k] += err;
                    }
                }
            }
        }
    }
    on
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
    let k = (o.k * scale).max(1.0);
    let pad = k.ceil() as usize + 2;
    let ow = (size.x * scale).ceil().max(1.0) as usize;
    let oh = (size.y * scale).ceil().max(1.0) as usize;
    let (cw, ch) = (ow + 2 * pad, oh + 2 * pad);
    let n = cw * ch;
    let off = pad as f32;
    let rects: Vec<R> = squares
        .iter()
        .map(|q| R {
            x: (q.rect.left() * scale).round() + off,
            y: (q.rect.top() * scale).round() + off,
            w: (q.rect.width() * scale).round().max(1.0),
            h: (q.rect.height() * scale).round().max(1.0),
            fill: q.fill,
        })
        .collect();
    let mut owner = vec![-1i32; n];
    let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, q) in squares.iter().enumerate() {
        groups.entry(q.group).or_default().push(i);
    }
    let blend = o.blend * scale;
    for idx in groups.values() {
        // Chaque groupe ne calcule que sa boîte (ses formes et la portée de la fusion)
        let (mut bx0, mut by0, mut bx1, mut by1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
        for &i in idx {
            let q = rects[i];
            bx0 = bx0.min(q.x - k);
            by0 = by0.min(q.y - k);
            bx1 = bx1.max(q.x + q.w + k);
            by1 = by1.max(q.y + q.h + k);
        }
        let gx = bx0.floor().max(0.0) as usize;
        let gy = by0.floor().max(0.0) as usize;
        let lw = ((bx1.ceil() as usize + 1).min(cw)).saturating_sub(gx);
        let lh = ((by1.ceil() as usize + 1).min(ch)).saturating_sub(gy);
        if lw == 0 || lh == 0 {
            continue;
        }
        let ln = lw * lh;
        let mut dist = vec![1e9f32; ln];
        let mut raw = vec![1e9f32; ln];
        let mut arg = vec![-1i32; ln];
        let mut raw2 = vec![1e9f32; ln];
        let mut arg2 = vec![-1i32; ln];
        for &i in idx {
            let q = rects[i];
            let (hw, hh) = (q.w / 2.0, q.h / 2.0);
            let (cx, cy) = (q.x + hw, q.y + hh);
            let x0 = ((q.x - k).floor().max(gx as f32)) as usize;
            let x1 = ((q.x + q.w + k).ceil() as usize).min(gx + lw - 1);
            let y0 = ((q.y - k).floor().max(gy as f32)) as usize;
            let y1 = ((q.y + q.h + k).ceil() as usize).min(gy + lh - 1);
            for y in y0..=y1 {
                for x in x0..=x1 {
                    let qx = (x as f32 + 0.5 - cx).abs() - hw;
                    let qy = (y as f32 + 0.5 - cy).abs() - hh;
                    let d = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0);
                    let j = (y - gy) * lw + (x - gx);
                    let a = dist[j];
                    let hk = (k - (a - d).abs()).max(0.0) / k;
                    dist[j] = a.min(d) - hk * hk * k * 0.25;
                    // Le plus proche, et le plus proche d'une autre couleur : de quoi tramer le
                    // passage de l'une à l'autre
                    let ii = i as i32;
                    if d < raw[j] {
                        if arg[j] >= 0 && rects[arg[j] as usize].fill != q.fill {
                            raw2[j] = raw[j];
                            arg2[j] = arg[j];
                        } else if arg2[j] >= 0 && rects[arg2[j] as usize].fill == q.fill {
                            raw2[j] = 1e9;
                            arg2[j] = -1;
                        }
                        raw[j] = d;
                        arg[j] = ii;
                    } else if rects[arg[j] as usize].fill != q.fill && d < raw2[j] {
                        raw2[j] = d;
                        arg2[j] = ii;
                    }
                }
            }
        }
        let in_u: Vec<bool> = raw.iter().map(|&r| r <= 0.0).collect();
        let r = k * 0.5;
        let r2 = f64::from(r * r);
        let d1 = edt(&in_u, lw, lh);
        let out_d: Vec<bool> = d1.iter().map(|&d| d >= r2).collect();
        let d2 = edt(&out_d, lw, lh);
        // Les congés : une densité par case, puis la trame choisit les cases allumées
        let mut dens = vec![-1.0f32; ln];
        for j in 0..ln {
            if arg[j] < 0 || in_u[j] || dist[j] > 0.0 || d2[j] < r2 {
                continue;
            }
            let dep = (-dist[j] / (k * 0.25)).min(1.0);
            if dep < 0.04 {
                continue;
            }
            let near = 1.0 - raw[j] / (raw[j] - dist[j] + 1e-6);
            dens[j] = dep * 0.45 + near * 0.55;
        }
        let on = atkinson(&dens, lw, lh);
        let filled: Vec<bool> = (0..ln).map(|j| in_u[j] || on[j]).collect();
        // Deux couleurs : un front droit centré sur la jonction, large de `blend` ou du pont
        let mut mix = vec![-1.0f32; ln];
        if blend > 0.0 {
            for j in 0..ln {
                if !filled[j] || arg2[j] < 0 || raw2[j] >= 1e8 {
                    continue;
                }
                let px = (gx + j % lw) as f32 + 0.5;
                let py = (gy + j / lw) as f32 + 0.5;
                let a = rects[arg[j] as usize];
                let b = rects[arg2[j] as usize];
                let (ca, cb) = (a.cheb(px, py), b.cheb(px, py));
                let gap_x = (b.x - (a.x + a.w)).max(a.x - (b.x + b.w));
                let gap_y = (b.y - (a.y + a.h)).max(a.y - (b.y + b.h));
                let g = gap_x.max(gap_y).max(0.0);
                let p = 0.5 + (ca - cb) / (2.0 * blend.max(g));
                if p > 0.0 {
                    mix[j] = p.min(1.0);
                }
            }
        }
        let swap = atkinson(&mix, lw, lh);
        for j in 0..ln {
            if filled[j] {
                let gj = (gy + j / lw) * cw + gx + j % lw;
                owner[gj] = if swap[j] { arg2[j] } else { arg[j] };
            }
        }
    }

    let mut img = ColorImage::filled([ow, oh], Color32::TRANSPARENT);
    if let Some(sd) = o.shadow {
        let (sx, sy) = ((sd.dx * scale).round() as isize, (sd.dy * scale).round() as isize);
        let mut sdens = vec![-1.0f32; ow * oh];
        for y in 0..oh {
            for x in 0..ow {
                let (gxp, gyp) = (x + pad, y + pad);
                let (srcx, srcy) = (gxp as isize - sx, gyp as isize - sy);
                if srcx < 0 || srcy < 0 || srcx as usize >= cw || srcy as usize >= ch {
                    continue;
                }
                if owner[srcy as usize * cw + srcx as usize] >= 0 && owner[gyp * cw + gxp] < 0 {
                    sdens[y * ow + x] = sd.level;
                }
            }
        }
        let son = atkinson(&sdens, ow, oh);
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
                img.pixels_mut()[y * ow + x] = rects[i as usize].fill;
            }
        }
    }
    img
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
    let mut c = CACHE.lock().unwrap();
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
        let img = render(Vec2::new(60.0, 60.0), &[sq(10.0, 10.0, 30.0, 20.0, Color32::RED)], &Opts::default(), 1.0);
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
        let img = render(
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
        let img = render(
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
        let img = render(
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
