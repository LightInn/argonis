//! Le paysage d'Atlas, la nuit : ciel tramé, crête, deux collines, une forêt, et une lanterne
//! par faille critique (voir `desktop/docs/theme-atlas.md`, § 7). Pixels de 4 points, trame
//! ordonnée (Bayer 4 × 4) : c'est le seul endroit où les gros pixels sont voulus.
//!
//! L'image est petite (un pixel par case) et posée agrandie, filtrée au plus proche.

use std::hash::{Hash, Hasher};

use eframe::egui::{self, Color32, ColorImage, Rect};

use super::{meta, theme};

/// La taille d'un pixel du paysage, en points
pub const PX: f32 = 4.0;

const BAYER4: [u8; 16] = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];

const fn hex(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

/// La palette de nuit, dans l'ordre des indices du dessin
const NIGHT: [Color32; 15] = [
    hex(0x0f141b),  // 0 ciel, en haut
    hex(0x131a22),  // 1 ciel
    hex(0x18202a),  // 2 ciel, à l'horizon
    hex(0x1f2933),  // 3 crête
    hex(0x22302a),  // 4 colline
    hex(0x2a3a31),  // 5 bord de colline
    hex(0x2e4236),  // 6 seconde colline
    hex(0x263a2e),  // 7 seconde colline, ombre
    hex(0x1b2a22),  // 8 forêt
    hex(0x141f19),  // 9 forêt, ombre ; troncs
    theme::LANTERN, // 10 lanterne
    hex(0x7a6230),  // 11 halo
    hex(0x232b36),  // 12 nuage
    hex(0x1c232c),  // 13 nuage, ombre
    hex(0x5d6878),  // 14 étoile
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Scene {
    /// Abscisses des sapins, en points
    pub pines: Vec<f32>,
    /// Abscisses des chênes, en points
    pub oaks: Vec<f32>,
    /// Nuages : (x, y, longueur), en points
    pub clouds: Vec<(f32, f32, f32)>,
    /// Lanternes : (x, y), en points
    pub lights: Vec<(f32, f32)>,
    /// Des étoiles dans le haut du ciel
    pub stars: bool,
}

fn wave(x: f32, s: f32) -> f32 {
    (x * 0.021 * s + s).sin() * 0.5 + (x * 0.053 * s + s * 3.0).sin() * 0.3 + (x * 0.11 + s * 7.0).sin() * 0.2
}

/// La ligne de la seconde colline à l'abscisse `x` (en points), pour y poser une lanterne.
pub fn ground(x: f32, h: f32) -> f32 {
    let hh = (h / PX).ceil();
    let x0 = (x / PX).round();
    ((hh * (0.74 + wave(x0 + 40.0, 0.6) * 0.07)).round() + 1.0) * PX
}

/// Une scène par défaut : une forêt régulière, deux nuages, une lanterne par critique.
pub fn scene(width: f32, height: f32, critical: u32) -> Scene {
    let pines: Vec<f32> =
        (0..((width / 34.0) as usize)).map(|i| 18.0 + i as f32 * 34.0 + ((i * 13) % 9) as f32).collect();
    let oaks: Vec<f32> = (0..((width / 150.0) as usize)).map(|i| 70.0 + i as f32 * 150.0).collect();
    let n = critical.min(12) as usize;
    let lights = (0..n)
        .map(|i| {
            let x = width * (0.18 + 0.64 * (i as f32 + 0.5) / n.max(1) as f32);
            (x, ground(x, height) - 22.0)
        })
        .collect();
    Scene {
        pines,
        oaks,
        clouds: vec![(width * 0.16, height * 0.22, 46.0), (width * 0.68, height * 0.15, 34.0)],
        lights,
        stars: critical == 0,
    }
}

/// Le dessin, un indice de palette par pixel du paysage
pub fn render(w: usize, h: usize, sc: &Scene) -> ColorImage {
    let mut g = vec![0u8; w * h];
    let hf = h as f32;
    for y in 0..h {
        for x in 0..w {
            let t = y as f32 / hf;
            let b = BAYER4[(y % 4) * 4 + (x % 4)] as f32 / 16.0;
            let xf = x as f32;
            let mut c = if t < 0.22 {
                0
            } else if t < 0.42 {
                if b < (t - 0.22) * 5.0 { 1 } else { 0 }
            } else if t < 0.6 {
                if b < (t - 0.42) * 5.5 { 2 } else { 1 }
            } else {
                2
            };
            let ridge = hf * (0.42 + wave(xf, 1.3) * 0.1);
            let hill = hf * (0.6 + wave(xf + 90.0, 0.8) * 0.09);
            let hill2 = hf * (0.74 + wave(xf + 40.0, 0.6) * 0.07);
            let yf = y as f32;
            if yf > ridge {
                c = 3;
            }
            if yf > hill {
                c = if yf - hill < 3.0 && b < 0.5 { 5 } else { 4 };
            }
            if yf > hill2 {
                c = if yf - hill2 < 2.0 || b >= (yf - hill2) / (hf - hill2) { 6 } else { 7 };
            }
            if yf > hf * 0.9 {
                c = if b < 0.5 { 7 } else { 8 };
            }
            g[y * w + x] = c;
        }
    }
    let put = |x: i32, y: i32, c: u8, g: &mut Vec<u8>| {
        if x >= 0 && y >= 0 && (x as usize) < w && (y as usize) < h {
            g[y as usize * w + x as usize] = c;
        }
    };
    if sc.stars {
        for i in 0..(w / 9) {
            let mut hs = std::collections::hash_map::DefaultHasher::new();
            i.hash(&mut hs);
            let v = hs.finish();
            let x = (v % w as u64) as i32;
            let y = ((v >> 20) % ((h as u64 * 3) / 10).max(1)) as i32;
            put(x, y, 14, &mut g);
        }
    }
    for &tx in &sc.pines {
        let x0 = (tx / PX).round() as i32;
        let base = (hf * (0.74 + wave(x0 as f32 + 40.0, 0.6) * 0.07)).round() as i32 + 1;
        let hgt = 7 + (x0 * 7).rem_euclid(6);
        for k in 0..hgt {
            let half = ((hgt - k) as f32 / 2.2).floor() as i32;
            for dx in -half..=half {
                put(x0 + dx, base - k, if dx < 0 { 9 } else { 8 }, &mut g);
            }
        }
    }
    for &tx in &sc.oaks {
        let x0 = (tx / PX).round() as i32;
        let base = (hf * (0.74 + wave(x0 as f32 + 40.0, 0.6) * 0.07)).round() as i32;
        let r = 3 + x0.rem_euclid(3);
        for dy in -r * 2..=0 {
            for dx in -r..=r {
                if ((dx * dx + (dy + r) * (dy + r)) as f32).sqrt() <= r as f32 + 0.3 {
                    put(x0 + dx, base - r + dy, if dx + dy < -r { 7 } else { 8 }, &mut g);
                }
            }
        }
        for k in 0..r {
            put(x0, base - k, 9, &mut g);
        }
    }
    for &(cx, cy, cl) in &sc.clouds {
        let (x0, y0) = (cx / PX, cy / PX);
        let puffs = [
            (0.0, 0.0, cl * 0.28),
            (cl * 0.3, -cl * 0.12, cl * 0.34),
            (cl * 0.62, 0.0, cl * 0.26),
            (cl * 0.85, 0.05 * cl, cl * 0.18),
        ];
        let (ya, yb) = ((y0 - cl * 0.5).floor() as i32, (y0 + cl * 0.12) as i32);
        let (xa, xb) = ((x0 - cl * 0.3).floor() as i32, (x0 + cl * 1.1) as i32);
        for y in ya..=yb {
            for x in xa..=xb {
                let inside = puffs.iter().any(|&(dx, dy, r)| {
                    let (ex, ey) = (x as f32 - x0 - dx, (y as f32 - y0 - dy) * 1.25);
                    (ex * ex + ey * ey).sqrt() <= r
                });
                if inside {
                    put(x, y, if y as f32 > y0 && (x + y) % 2 != 0 { 13 } else { 12 }, &mut g);
                }
            }
        }
    }
    for &(lx, ly) in &sc.lights {
        let (x0, y0) = ((lx / PX).round() as i32, (ly / PX).round() as i32);
        for dy in -3..=3i32 {
            for dx in -3..=3i32 {
                let d = dx.abs().max(dy.abs());
                let (xx, yy) = (x0 + dx, y0 + dy);
                if d == 0 {
                    put(xx, yy, 10, &mut g);
                } else if d == 1 || (d == 2 && (xx + yy).rem_euclid(2) == 0) {
                    put(xx, yy, 11, &mut g);
                }
            }
        }
        for k in 1..=3 {
            put(x0, y0 + k, 9, &mut g);
        }
    }
    ColorImage::new([w, h], g.into_iter().map(|c| NIGHT[c as usize]).collect())
}

/// Peint le paysage dans `area`, recadré en haut à gauche sur la grille de `PX` points.
pub fn paint(ui: &egui::Ui, area: Rect, sc: &Scene) {
    if !ui.is_rect_visible(area) {
        return;
    }
    let (w, h) = ((area.width() / PX).ceil().max(1.0) as usize, (area.height() / PX).ceil().max(1.0) as usize);
    let mut hs = std::collections::hash_map::DefaultHasher::new();
    (w, h, sc.stars).hash(&mut hs);
    for v in sc.pines.iter().chain(&sc.oaks) {
        v.to_bits().hash(&mut hs);
    }
    for (a, b, c) in &sc.clouds {
        (a.to_bits(), b.to_bits(), c.to_bits()).hash(&mut hs);
    }
    for (a, b) in &sc.lights {
        (a.to_bits(), b.to_bits()).hash(&mut hs);
    }
    0xa71a5u32.hash(&mut hs);
    let tex = meta::cached(ui.ctx(), hs.finish(), || render(w, h, sc));
    let full = Rect::from_min_size(area.min, egui::vec2(w as f32 * PX, h as f32 * PX));
    let painter = ui.painter().with_clip_rect(area.intersect(ui.clip_rect()));
    painter.image(
        tex.id(),
        full,
        Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
        Color32::WHITE.gamma_multiply(ui.opacity()),
    );
}
