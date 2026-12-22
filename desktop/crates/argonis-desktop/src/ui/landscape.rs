//! Le pré de nuit d'Atlas (docs/design/atlas.md, « Fonds et paysages en pixel art »), en bandeau.
//!
//! Grammaire : un élément, un sens. Le ciel dit l'heure (palettes crépuscule, nuit, aube),
//! chaque lanterne une faille critique ouverte (24 au plus), les lucioles une collecte en
//! cours, la brume un serveur muet (elle monte avec les jours de silence). Rien n'est allumé
//! sans état réel ; la lune et les nuages ne disent rien, ils sont là pour l'heure.
//!
//! Grain de 1 point, une seule taille. Les fonds sont en bandes plates, les halos des
//! lanternes en trame Atkinson. L'image est calculée une fois par état (et par heure), puis
//! posée telle quelle, filtrée au plus proche.

#![expect(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    reason = "noyau pixel : grilles de taille connue indexées par (x, y), et conversions \
              entre coordonnées entières et flottantes bornées par la taille de l'image ; \
              les noms courts (x, y, w, h, k) sont ceux des formules ; les couleurs \
              s'écrivent 0xRRGGBB, comme dans la bible de design"
)]

use std::hash::{Hash as _, Hasher as _};

use eframe::egui::{self, Color32, ColorImage, Rect};

use super::{meta, theme};

/// La taille d'un pixel du paysage, en points : le grain de la bible
pub const PX: f32 = 1.0;

/// Au plus tant de lanternes : au-delà, le pré dirait la même chose en plus confus
pub const MAX_LANTERNS: u32 = 24;

const fn hex(v: u32) -> [f32; 3] {
    [((v >> 16) & 0xff) as f32, ((v >> 8) & 0xff) as f32, (v & 0xff) as f32]
}

/// Une palette de ciel : cinq tons du haut vers l'horizon, trois crêtes, un liseré
#[derive(Clone, Copy)]
struct Pal {
    sky: [[f32; 3]; 5],
    hills: [[f32; 3]; 3],
    rim: [f32; 3],
}

const DUSK: Pal = Pal {
    sky: [hex(0x0b0f24), hex(0x151a3a), hex(0x251f45), hex(0x3a2747), hex(0x55324a)],
    hills: [hex(0x1d1a33), hex(0x141327), hex(0x070a12)],
    rim: hex(0x7a5266),
};
const NIGHT: Pal = Pal {
    sky: [hex(0x04060d), hex(0x070b17), hex(0x0a1021), hex(0x0e162b), hex(0x131c36)],
    hills: [hex(0x111a2e), hex(0x0c1322), hex(0x070a12)],
    rim: hex(0x2c3a5e),
};
const DAWN: Pal = Pal {
    sky: [hex(0x090f22), hex(0x132040), hex(0x1f335a), hex(0x344a70), hex(0x56627e)],
    hills: [hex(0x172238), hex(0x10182a), hex(0x070a12)],
    rim: hex(0x5f7096),
};

fn mix(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

fn lerp_pal(a: &Pal, b: &Pal, t: f32) -> Pal {
    let mut p = *a;
    for i in 0..5 {
        p.sky[i] = mix(a.sky[i], b.sky[i], t);
    }
    for i in 0..3 {
        p.hills[i] = mix(a.hills[i], b.hills[i], t);
    }
    p.rim = mix(a.rim, b.rim, t);
    p
}

/// La palette de l'heure `h` (0..24) : crépuscule de 18 h 30 à 23 h, nuit puis aube jusqu'à
/// 6 h 30, et le jour remonte doucement vers le crépuscule.
fn pal_at(h: f32) -> Pal {
    if (18.5..23.0).contains(&h) {
        lerp_pal(&DUSK, &NIGHT, (h - 18.5) / 4.5)
    } else if !(6.5..23.0).contains(&h) {
        let u = if h >= 23.0 { h - 23.0 } else { h + 1.0 } / 7.5;
        lerp_pal(&NIGHT, &DAWN, u)
    } else {
        lerp_pal(&DAWN, &DUSK, (h - 6.5) / 12.0)
    }
}

fn interp(stops: &[[f32; 3]], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0) * (stops.len() - 1) as f32;
    let i = (t.floor() as usize).min(stops.len() - 2);
    mix(stops[i], stops[i + 1], t - i as f32)
}

const fn color(c: [f32; 3]) -> Color32 {
    Color32::from_rgb(c[0].round() as u8, c[1].round() as u8, c[2].round() as u8)
}

/// Un générateur pseudo-aléatoire stable (mulberry32) : le même pré à chaque image
fn rng(seed: u32) -> impl FnMut() -> f32 {
    let mut a = seed;
    move || {
        a = a.wrapping_add(0x6d2b_79f5);
        let mut t = a;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 0x3d));
        ((t ^ (t >> 14)) as f32) / 4_294_967_300.0
    }
}

fn hash01(i: u32) -> f32 {
    let mut hs = std::collections::hash_map::DefaultHasher::new();
    i.hash(&mut hs);
    (hs.finish() % 10_000) as f32 / 10_000.0
}

/// L'état que le pré traduit
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Scene {
    /// Failles critiques ouvertes : une lanterne chacune, 24 au plus
    pub critical: u32,
    /// Une collecte est en cours : des lucioles
    pub running: bool,
    /// Jours de silence du serveur le plus muet : la brume (7 au plus)
    pub fog: u32,
    /// L'heure locale, de 0 à 24 ; seule sa partie entière change l'image
    pub hour: f32,
}

impl Scene {
    /// Le pré de l'heure qu'il est, pour cet état
    pub fn now(critical: u32, running: bool, fog: u32) -> Self {
        Self { critical, running, fog, hour: local_hour() }
    }
}

/// L'heure locale (0..24) : le ciel ne change qu'une fois par heure
#[cfg(unix)]
#[expect(unsafe_code, reason = "la libc est la seule source du fuseau local sans dépendance de plus")]
pub fn local_hour() -> f32 {
    // SAFETY: `time` accepte un pointeur nul et ne fait que lire l'horloge.
    let t = unsafe { libc::time(std::ptr::null_mut()) };
    // SAFETY: `tm` n'a que des champs entiers et pointeurs, valides une fois mis à zéro.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `localtime_r` remplit la structure fournie et ne garde aucun pointeur.
    if unsafe { libc::localtime_r(&raw const t, &raw mut tm) }.is_null() {
        return utc_hour();
    }
    tm.tm_hour as f32 + tm.tm_min as f32 / 60.0
}

/// L'heure locale (0..24) : le ciel ne change qu'une fois par heure
#[cfg(windows)]
#[expect(unsafe_code, reason = "GetLocalTime est la seule source du fuseau local sans dépendance de plus")]
pub fn local_hour() -> f32 {
    // SAFETY: `GetLocalTime` remplit la structure fournie.
    let st = unsafe {
        let mut st: windows_sys::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut st);
        st
    };
    st.wHour as f32 + st.wMinute as f32 / 60.0
}

#[cfg(not(any(unix, windows)))]
pub fn local_hour() -> f32 {
    utc_hour()
}

#[cfg(not(windows))]
fn utc_hour() -> f32 {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    ((s % 86_400) as f32) / 3600.0
}

/// [base, amplitude, fréquence] des trois crêtes, du plus loin au plus proche, pour un bandeau
const RIDGES: [[f32; 3]; 3] = [[0.50, 0.12, 0.011], [0.66, 0.10, 0.017], [0.84, 0.07, 0.026]];
const SEED: f32 = 3.1;

fn ridge_top(i: usize, x: f32, h: f32) -> i32 {
    let [b, a, f] = RIDGES[i];
    let sd = SEED + i as f32 * 1.7;
    (h * b
        + h * a
            * (0.6 * (x * f + sd).sin() + 0.3 * (2.3 * x * f + sd * 2.0).sin() + 0.1 * (5.1 * x * f + sd * 3.0).sin()))
    .round() as i32
}

/// La crête du milieu à l'abscisse `x` : là où se posent les lanternes
pub fn ground(x: f32, h: f32) -> f32 {
    ridge_top(1, x / PX, h / PX) as f32 * PX
}

struct Canvas {
    w: usize,
    h: usize,
    px: Vec<Color32>,
}

impl Canvas {
    fn put(&mut self, x: i32, y: i32, c: Color32) {
        if x >= 0 && y >= 0 && (x as usize) < self.w && (y as usize) < self.h {
            self.px[y as usize * self.w + x as usize] = c;
        }
    }
    fn rect(&mut self, (x, y): (i32, i32), (w, h): (i32, i32), c: Color32) {
        for yy in y..y + h {
            for xx in x..x + w {
                self.put(xx, yy, c);
            }
        }
    }
}

/// Le halo carré d'une lanterne : une intensité qui décroît avec la distance de Chebyshev,
/// tramée par diffusion d'erreur Atkinson (6/8 de l'erreur, sur six voisins).
fn halo(cv: &mut Canvas, core: (i32, i32, i32), spread: i32, strength: f32, glow: Color32) {
    let (x0, y0, s) = core;
    let n = (s + spread * 2) as usize;
    let mut e = vec![0.0f32; n * n];
    for j in 0..n {
        for i in 0..n {
            let (dx, dy) = (i as i32 - spread, j as i32 - spread);
            let d = (-dx).max(dx - s + 1).max(-dy).max(dy - s + 1).max(0);
            e[j * n + i] = if d == 0 { 0.0 } else { strength * (1.0 - d as f32 / spread as f32).max(0.0).powf(1.6) };
        }
    }
    for j in 0..n {
        for i in 0..n {
            let v = e[j * n + i];
            let on = v >= 0.5;
            let err = (v - if on { 1.0 } else { 0.0 }) / 8.0;
            if on {
                cv.put(x0 - spread + i as i32, y0 - spread + j as i32, glow);
            }
            for (di, dj) in [(1i32, 0i32), (2, 0), (-1, 1), (0, 1), (1, 1), (0, 2)] {
                let (ii, jj) = (i as i32 + di, j as i32 + dj);
                if ii >= 0 && (ii as usize) < n && (jj as usize) < n {
                    e[jj as usize * n + ii as usize] += err;
                }
            }
        }
    }
}

/// Le dessin, un pixel par point
pub fn render(w: usize, h: usize, sc: &Scene) -> ColorImage {
    let pal = pal_at(sc.hour.rem_euclid(24.0));
    let mut l = Layers {
        wf: w as f32,
        hf: h as f32,
        mid: pal.sky[2],
        pal,
        cv: Canvas { w, h, px: vec![Color32::BLACK; w * h] },
    };
    l.sky();
    l.stars();
    l.moon(sc.hour);
    l.clouds();
    l.ridges();
    l.fog(sc.fog.min(7));
    l.lanterns(sc.critical.min(MAX_LANTERNS));
    if sc.running {
        l.fireflies();
    }
    ColorImage::new([w, h], l.cv.px)
}

/// Le pré en cours de dessin, couche par couche
struct Layers {
    wf: f32,
    hf: f32,
    pal: Pal,
    /// Le ton du milieu du ciel
    mid: [f32; 3],
    cv: Canvas,
}

impl Layers {
    /// Le lointain se fond dans le ciel : rien ne concurrence le texte
    fn at(&self, c: [f32; 3]) -> [f32; 3] {
        mix(c, self.mid, 0.28)
    }

    /// Ciel : neuf bandes plates, plus serrées en haut
    fn sky(&mut self) {
        let hf = self.hf;
        for i in 0..9 {
            let y0 = (hf * (i as f32 / 9.0).powf(0.8)).round() as i32;
            let y1 = (hf * ((i + 1) as f32 / 9.0).powf(0.8)).round() as i32;
            let c = color(interp(&self.pal.sky, i as f32 / 8.0));
            self.cv.rect((0, y0), (self.cv.w as i32, y1 - y0 + 1), c);
        }
    }

    /// Étoiles sombres, pour ne pas concurrencer le texte
    fn stars(&mut self) {
        let (wf, hf) = (self.wf, self.hf);
        let stars = [hex(0xc3c8d6), hex(0x8e95aa), hex(0x636a80)].map(|c| color(self.at(c)));
        let mut r = rng(7);
        let n_stars = (wf * hf / 1400.0).round() as usize;
        for _ in 0..n_stars {
            let (sx, sy) = ((r() * wf) as i32, (r() * hf * RIDGES[0][0]) as i32);
            let pick = r();
            if sy >= ridge_top(0, sx as f32, hf) - 4 {
                continue;
            }
            let c = stars[usize::from(pick >= 0.12) + usize::from(pick >= 0.5)];
            self.cv.put(sx, sy, c);
        }
    }

    /// La lune, toujours à droite : elle glisse d'est en ouest avec la nuit
    fn moon(&mut self, hour: f32) {
        let (wf, hf) = (self.wf, self.hf);
        let t = ((hour - 18.5 + 24.0).rem_euclid(24.0) / 12.0).clamp(0.0, 1.0);
        let (mx, my) =
            ((wf * (0.93 - 0.18 * t)).round() as i32, (hf * (0.16 + 0.1 * (t - 0.5).abs() * 2.0)).round() as i32);
        let (moon_a, moon_b) = (color(self.at(hex(0xd9dce6))), color(self.at(hex(0xaeb4c4))));
        let rr = 7;
        for yy in -rr..=rr {
            for xx in (-rr..=rr).filter(|xx| xx * xx + yy * yy <= rr * rr + 2) {
                let shade =
                    (xx + 3) * (xx + 3) + (yy - 1) * (yy - 1) < 8 || (xx > 2 && xx * xx + yy * yy > rr * rr - 12);
                self.cv.put(mx + xx, my + yy, if shade { moon_b } else { moon_a });
            }
        }
    }

    /// Nuages : des rangées plates en deux tons
    fn clouds(&mut self) {
        let (wf, hf) = (self.wf, self.hf);
        let ca = color(self.at(mix(self.pal.sky[3], hex(0x9aa3bd), 0.22)));
        let cb = color(self.at(mix(self.pal.sky[2], hex(0x9aa3bd), 0.1)));
        let mut rc = rng(11);
        for _ in 0..((wf / 260.0).ceil() as usize).max(2) {
            let (x0, y, len) =
                ((rc() * wf) as i32, (hf * (0.06 + rc() * (RIDGES[0][0] - 0.24))) as i32, 50 + (rc() * 120.0) as i32);
            self.cv.rect((x0 + 12, y), (len - 24, 2), ca);
            self.cv.rect((x0, y + 2), (len, 3), ca);
            self.cv.rect((x0 + 6, y + 5), (len - 20, 2), cb);
        }
    }

    /// Crêtes : corps, ombre, liseré, du plus loin au plus proche
    fn ridges(&mut self) {
        let hf = self.hf;
        let (w, h) = (self.cv.w as i32, self.cv.h as i32);
        for (ri, &hill) in self.pal.hills.iter().enumerate() {
            let body = if ri == 2 { hill } else { self.at(hill) };
            let shade = color(mix(body, [0.0; 3], 0.18));
            let rim =
                color(if ri == 2 { mix(body, self.pal.rim, 0.35) } else { self.at(mix(hill, self.pal.rim, 0.55)) });
            let body = color(body);
            for x in 0..w {
                let top = ridge_top(ri, x as f32, hf);
                self.cv.rect((x, top), (1, h - top), body);
                if ri < 2 {
                    self.cv.rect((x, top + (hf * 0.08) as i32), (1, (hf * 0.03).max(1.0) as i32), shade);
                }
                self.cv.put(x, top, rim);
            }
        }
    }

    /// Brume : une traînée par jour de silence, plus haute avec les jours
    fn fog(&mut self, fog: u32) {
        if fog == 0 {
            return;
        }
        let (wf, hf) = (self.wf, self.hf);
        let fc = color(self.at(hex(0x8e95aa)));
        let mut rf = rng(5);
        for _ in 0..(6 + fog * 8) {
            let fy = (hf * (RIDGES[2][0] + 0.04 - rf() * (0.08 + fog as f32 * 0.04))) as i32;
            let (fx, fl) = ((rf() * wf) as i32, 40 + (rf() * 160.0) as i32);
            self.cv.rect((fx, fy), (fl, 1), fc);
        }
    }

    /// Lanternes : une par faille critique ouverte, posées sur la crête du milieu
    fn lanterns(&mut self, n: u32) {
        if n == 0 {
            return;
        }
        let (wf, hf) = (self.wf, self.hf);
        let lan = hex(0xf3c15a);
        let glow = color(mix(lan, self.mid, 0.35));
        let pole = color(mix(lan, self.pal.hills[1], 0.6));
        for i in 0..n {
            let fx = 0.08 + 0.84 * (i as f32 + 0.5) / n as f32 + (hash01(i + 1) - 0.5) * 0.6 / n as f32;
            let lx = (wf * fx).round() as i32;
            let ly = ridge_top(1, lx as f32, hf) - 7;
            halo(&mut self.cv, (lx, ly, 4), 12, 0.72, glow);
            self.cv.rect((lx + 1, ly + 4), (2, 4), pole);
            self.cv.rect((lx, ly), (4, 4), color(lan));
        }
    }

    /// Lucioles : seulement pendant une collecte
    fn fireflies(&mut self) {
        let (wf, hf) = (self.wf, self.hf);
        let fly = Color32::from_rgb(0xc9, 0xd9, 0x7a);
        let mut rl = rng(13);
        for _ in 0..((wf / 70.0) as usize).clamp(6, 20) {
            let (x, y) = ((rl() * wf) as i32, (hf * (RIDGES[0][0] + rl() * (0.96 - RIDGES[0][0]))) as i32);
            self.cv.rect((x, y), (2, 2), fly);
        }
    }
}

/// Peint le pré dans `area`, calé en haut à gauche.
pub fn paint(ui: &egui::Ui, area: Rect, sc: &Scene) {
    if !ui.is_rect_visible(area) {
        return;
    }
    let (w, h) = ((area.width() / PX).ceil().max(1.0) as usize, (area.height() / PX).ceil().max(1.0) as usize);
    let mut hs = std::collections::hash_map::DefaultHasher::new();
    (w, h, sc.critical.min(MAX_LANTERNS), sc.running, sc.fog.min(7), sc.hour.floor() as i32, 0x9e_a7u32).hash(&mut hs);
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

/// Ce que dit le pré, en une phrase : pour les lecteurs d'écran et l'infobulle
pub fn says(sc: &Scene) -> String {
    let mut parts = Vec::new();
    parts.push(match sc.critical {
        0 => "Aucune lanterne : pas de faille critique ouverte".to_owned(),
        1 => "1 lanterne : une faille critique ouverte".to_owned(),
        n => format!("{n} lanternes : {n} failles critiques ouvertes"),
    });
    if sc.running {
        parts.push("des lucioles : une collecte est en cours".to_owned());
    }
    if sc.fog > 0 {
        parts.push(format!("de la brume : un serveur est muet depuis {} j", sc.fog));
    }
    let _ = theme::LANTERN;
    parts.join(" ; ") + "."
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lanterns_follow_critical_findings() {
        let count =
            |img: &ColorImage| img.pixels().iter().filter(|c| **c == Color32::from_rgb(0xf3, 0xc1, 0x5a)).count();
        let none = render(600, 132, &Scene { critical: 0, hour: 1.0, ..Default::default() });
        let three = render(600, 132, &Scene { critical: 3, hour: 1.0, ..Default::default() });
        let many = render(1600, 132, &Scene { critical: 400, hour: 1.0, ..Default::default() });
        assert_eq!(count(&none), 0);
        assert_eq!(count(&three), 3 * 16);
        assert_eq!(count(&many), MAX_LANTERNS as usize * 16, "24 lanternes au plus");
    }

    #[test]
    fn sky_tells_the_hour() {
        let night = render(200, 100, &Scene { hour: 2.0, ..Default::default() });
        let dusk = render(200, 100, &Scene { hour: 19.0, ..Default::default() });
        assert_ne!(night.pixels()[50 * 200], dusk.pixels()[50 * 200]);
    }

    #[test]
    fn says_what_it_shows() {
        let s = says(&Scene { critical: 2, running: true, fog: 3, hour: 0.0 });
        assert!(s.contains("2 lanternes") && s.contains("lucioles") && s.contains("3 j"), "{s}");
    }
}
