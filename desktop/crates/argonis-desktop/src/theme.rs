//! Couleurs et style de l'application.

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke};

pub const BG: Color32 = Color32::from_rgb(0x11, 0x14, 0x1a);
pub const PANEL: Color32 = Color32::from_rgb(0x17, 0x1b, 0x23);
pub const CARD: Color32 = Color32::from_rgb(0x1e, 0x23, 0x2d);
pub const BORDER: Color32 = Color32::from_rgb(0x2b, 0x31, 0x3d);
pub const TEXT: Color32 = Color32::from_rgb(0xe6, 0xe8, 0xec);
pub const MUTED: Color32 = Color32::from_rgb(0x8b, 0x93, 0xa1);
pub const ACCENT: Color32 = Color32::from_rgb(0x5b, 0x9c, 0xff);
pub const OK: Color32 = Color32::from_rgb(0x3f, 0xb9, 0x7a);
pub const WARN: Color32 = Color32::from_rgb(0xe8, 0xa3, 0x3d);
pub const DANGER: Color32 = Color32::from_rgb(0xec, 0x5b, 0x5b);

/// Couleur d'une sévérité.
pub fn severity(s: &str) -> Color32 {
    match s {
        "CRITICAL" => Color32::from_rgb(0xe5, 0x48, 0x4d),
        "HIGH" => Color32::from_rgb(0xf0, 0x8c, 0x3a),
        "MEDIUM" => Color32::from_rgb(0xe8, 0xc5, 0x47),
        "LOW" => Color32::from_rgb(0x5b, 0x9c, 0xff),
        _ => Color32::from_rgb(0x8b, 0x93, 0xa1),
    }
}

/// Couleur d'un niveau de priorité.
pub fn priority(level: &str) -> Color32 {
    match level {
        "urgent" => severity("CRITICAL"),
        "haute" => severity("HIGH"),
        "moyenne" => severity("MEDIUM"),
        _ => MUTED,
    }
}

/// Nom français d'une sévérité.
pub fn severity_label(s: &str) -> &'static str {
    match s {
        "CRITICAL" => "Critique",
        "HIGH" => "Élevée",
        "MEDIUM" => "Moyenne",
        "LOW" => "Faible",
        _ => "Inconnue",
    }
}

pub fn severity_plural(s: &str) -> &'static str {
    match s {
        "CRITICAL" => "Critiques",
        "HIGH" => "Élevées",
        "MEDIUM" => "Moyennes",
        "LOW" => "Faibles",
        _ => "Inconnues",
    }
}

/// Pastille de sévérité.
pub fn badge(ui: &mut egui::Ui, s: &str) {
    let c = severity(s);
    ui.label(
        RichText::new(format!(" {} ", severity_label(s)))
            .color(c)
            .size(12.0)
            .strong()
            .background_color(c.gamma_multiply(0.16)),
    );
}

/// Petit compteur coloré, discret quand il vaut zéro.
pub fn count(ui: &mut egui::Ui, n: u32, s: &str) {
    let c = if n == 0 { BORDER } else { severity(s) };
    ui.label(RichText::new(n.to_string()).color(c).strong().monospace());
}

pub fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(14))
}

pub fn heading(ui: &mut egui::Ui, t: &str) {
    ui.label(RichText::new(t).size(15.0).strong().color(TEXT));
}

pub fn muted(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).color(MUTED)
}

pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.global_style_mut(|style| {
        let v = &mut style.visuals;
        v.panel_fill = PANEL;
        v.window_fill = CARD;
        v.extreme_bg_color = BG;
        v.faint_bg_color = Color32::from_rgb(0x1a, 0x1f, 0x28);
        v.override_text_color = Some(TEXT);
        v.hyperlink_color = ACCENT;
        v.selection.bg_fill = ACCENT.gamma_multiply(0.35);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.inactive.corner_radius = CornerRadius::same(6);
        v.widgets.hovered.corner_radius = CornerRadius::same(6);
        v.widgets.active.corner_radius = CornerRadius::same(6);
        // Les lignes de tableau sont cliquables : la sélection de texte capterait les clics.
        style.interaction.selectable_labels = false;
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
    });
}

/// Pastille ronde d'état (la police par défaut n'a pas le caractère ●).
pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}
