//! Le mouvement : la seule façon d'animer. Chaque aide s'arrête d'elle-même ; avec le mouvement
//! coupé (« Réduire les animations », mode capture) tout montre son état final et seuls les
//! fondus de couleur restent.
//!
//! Les positions et tailles arrivent sur un ressort amorti (`spring` : un petit dépassement,
//! environ 6 %, puis le repos), l'opacité sur `cubic_out`. Les blocs d'une page arrivent les uns
//! après les autres (`STAGGER`) en fondu.

use crate::common::num;
use std::sync::atomic::{AtomicBool, Ordering};

use eframe::egui::{self, Context, Id};

/// Survol, entrée et sortie
pub const HOVER: f32 = 0.12;
/// Quelque chose glisse vers un autre repos (pouce d'un contrôle segmenté, bouton)
pub const MOVE: f32 = 0.18;
/// Un contenu arrive ou un bloc s'ouvre
pub const REVEAL: f32 = 0.22;
/// Un chiffre monte, une barre se remplit
pub const DATA: f32 = 0.60;
/// Délai entre deux blocs qui arrivent l'un après l'autre
pub const STAGGER: f32 = 0.055;
/// Un squelette traversé par son reflet
pub const SHIMMER: f32 = 1.3;

static ENABLED: AtomicBool = AtomicBool::new(true);

/// Une fois par image, depuis `App::ui` : coupé en mode capture et quand la personne le demande.
pub fn set_enabled(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Un ressort amorti de 0 à 1 sur `t` dans 0..=1 : départ vif, un petit dépassement, repos à 1
/// (exactement 1 dès t = 1).
pub fn spring(t: f32) -> f32 {
    if t <= 0.0 {
        return 0.0;
    }
    if t >= 1.0 {
        return 1.0;
    }
    let (zeta, w) = (0.62_f32, 11.0_f32);
    let wd = w * (1.0 - zeta * zeta).sqrt();
    let x = 1.0 - (-zeta * w * t).exp() * ((wd * t).cos() + zeta * w / wd * (wd * t).sin());
    let tail = ((t - 0.85) / 0.15).clamp(0.0, 1.0);
    x + (1.0 - x) * tail * tail
}

/// Part d'un parcours faite : 0 à `t0`, 1 dès `t0 + secs`. Pur, donc testable.
pub fn progress(now: f64, t0: f64, secs: f32) -> f32 {
    if secs <= 0.0 {
        return 1.0;
    }
    (num::f32_of_f64(now - t0) / secs).clamp(0.0, 1.0)
}

/// Une valeur qui rejoint `target` en `secs` (survol, barre, chiffre) ; instantanée sans mouvement.
pub fn ease(ctx: &Context, id: Id, target: f32, secs: f32) -> f32 {
    if !enabled() {
        return target;
    }
    ctx.animate_value_with_time(id, target, secs)
}

/// 0 → 1 (survol)
pub fn hover(ctx: &Context, id: Id, on: bool) -> f32 {
    ctx.animate_bool_with_time_and_easing(id, on, if enabled() { HOVER } else { 0.0 }, egui::emath::easing::cubic_out)
}

fn page_clock(_ctx: &Context) -> Id {
    Id::unique("motion_page_clock")
}

/// Une nouvelle page s'ouvre : ses blocs arrivent à nouveau.
pub fn restart_page(ctx: &Context) {
    let now = ctx.input(|i| i.time);
    ctx.data_mut(|d| d.insert_temp(page_clock(ctx), now));
}

/// Part (0..=1) de l'arrivée du bloc `index` de la page.
pub fn enter_progress(ctx: &Context, index: usize) -> f32 {
    if !enabled() {
        return 1.0;
    }
    let t0 = ctx.data(|d| d.get_temp::<f64>(page_clock(ctx))).unwrap_or(f64::NEG_INFINITY);
    let now = ctx.input(|i| i.time);
    let t = progress(now, t0 + num::f64_of(index) * f64::from(STAGGER), REVEAL);
    if t < 1.0 {
        ctx.request_repaint();
    }
    egui::emath::easing::cubic_out(t)
}

/// Un cycle sans fin (reflet, clignotement), dans 0..1, qui demande lui-même ses images ;
/// None sans mouvement.
pub fn cycle(ctx: &Context, secs: f32) -> Option<f32> {
    if !enabled() {
        return None;
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(33));
    let t = ctx.input(|i| i.time);
    Some(num::f32_of_f64((t / f64::from(secs)).fract()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_starts_at_zero_ends_at_one_and_overshoots_a_little() {
        assert!((spring(0.0) - 0.0).abs() < f32::EPSILON);
        assert!((spring(1.0) - 1.0).abs() < f32::EPSILON);
        let peak = (0..=100_u8).map(|i| spring(f32::from(i) / 100.0)).fold(0.0_f32, f32::max);
        assert!(peak > 1.0 && peak < 1.12, "{peak}");
    }

    #[test]
    fn progress_is_clamped() {
        assert!((progress(0.0, 1.0, 0.5) - 0.0).abs() < f32::EPSILON);
        assert!((progress(1.25, 1.0, 0.5) - 0.5).abs() < f32::EPSILON);
        assert!((progress(9.0, 1.0, 0.5) - 1.0).abs() < f32::EPSILON);
        assert!((progress(0.0, 1.0, 0.0) - 1.0).abs() < f32::EPSILON);
    }
}
