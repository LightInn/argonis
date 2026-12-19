//! Le design system d'Argonis Desktop : le thème **Atlas**, en sombre. La description complète
//! (principes, metasquares, paysage, composants) est dans `desktop/docs/theme-atlas.md` ; ce
//! fichier en porte les jetons, et les pages ne prennent leurs couleurs qu'ici.
//!
//! * Échelle d'espacement : 4 / 8 / 12 / 16 / 24 / 32 (`S1`…`S6`). Les cartes sont séparées de
//!   `GAP`, les pages gardent `GUTTER` de chaque côté et ne dépassent jamais `CONTENT_MAX`.
//! * Rayons : `R_SM` (pastilles), `R_MD` (boutons, champs), `R_LG` (cartes). Les metasquares
//!   (`ui::meta`) n'en ont jamais.
//! * Typographie : Geist pour tout le texte et les chiffres, Geist Mono pour les identifiants,
//!   les coordonnées, les versions et les sur-titres.
//! * Couleur : des gris chauds presque noirs, l'outremer `PRIMARY` pour la sélection et le focus,
//!   les couleurs de gravité réservées à la gravité.
//!
//! Polices : Geist et Geist Mono, SIL Open Font License, dans `assets/fonts`.

use crate::common::num;
use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Rect, RichText, Stroke, Vec2};

// ---- Échelle d'espacement
pub const S1: f32 = 4.0;
pub const S2: f32 = 8.0;
pub const S3: f32 = 12.0;
pub const S4: f32 = 16.0;
pub const S5: f32 = 24.0;
pub const S6: f32 = 32.0;
/// Écart entre deux cartes, dans les deux sens
pub const GAP: f32 = 16.0;
/// Écart entre deux contrôles d'un même groupe
pub const GAP_CTRL: f32 = 8.0;
/// Place gardée de chaque côté d'une page
pub const GUTTER: f32 = 40.0;
/// Une page ne dépasse jamais cette largeur : elle est centrée dans une fenêtre plus large
pub const CONTENT_MAX: f32 = 1320.0;
/// Marge intérieure d'une carte
pub const CARD_PAD: f32 = 20.0;

// ---- Hauteurs
/// Actions dans une ligne dense
pub const CONTROL_SM: f32 = 28.0;
/// Chaque contrôle d'une barre d'outils ou d'un formulaire
pub const CONTROL_H: f32 = 34.0;
/// Le contrôle principal d'une page (recherche, onglets)
pub const CONTROL_LG: f32 = 40.0;
/// Pastilles non interactives
pub const CHIP_H: f32 = 22.0;
/// Ligne de tableau
pub const TABLE_ROW_H: f32 = 44.0;
/// En-tête de tableau
pub const TABLE_HEAD_H: f32 = 34.0;
/// Ligne du rail de navigation
pub const NAV_ROW_H: f32 = 36.0;

// ---- Rayons
pub const R_XS: u8 = 2;
pub const R_SM: u8 = 6;
pub const R_MD: u8 = 8;
pub const R_LG: u8 = 10;

pub const fn r(v: u8) -> CornerRadius {
    CornerRadius::same(v)
}

// ---- Surfaces
pub const BG: Color32 = Color32::from_rgb(0x07, 0x0a, 0x12);
pub const NAV: Color32 = Color32::from_rgb(0x0e, 0x13, 0x20);
/// Fond d'une carte
pub const PANEL: Color32 = Color32::from_rgb(0x11, 0x15, 0x1e);
/// Surface en creux dans une carte (tuiles, pistes)
pub const INSET: Color32 = Color32::from_rgb(0x0b, 0x0f, 0x19);
pub const CARD: Color32 = Color32::from_rgb(0x15, 0x1b, 0x2b);
pub const CARD_HI: Color32 = Color32::from_rgb(0x18, 0x1e, 0x2e);
pub const BORDER: Color32 = Color32::from_rgb(0x1c, 0x22, 0x30);
pub const CONTROL_BORDER: Color32 = Color32::from_rgb(0x2b, 0x33, 0x46);
pub const BORDER_HI: Color32 = Color32::from_rgb(0x3a, 0x42, 0x56);
pub const FIELD: Color32 = Color32::from_rgb(0x15, 0x1b, 0x2b);
pub const HOVER_ROW: Color32 = Color32::from_rgb(0x15, 0x1a, 0x27);
pub const HOVER_CTRL: Color32 = Color32::from_rgb(0x1f, 0x26, 0x38);
pub const DIVIDE: Color32 = Color32::from_rgb(0x1f, 0x26, 0x38);
/// Ombre tramée des metasquares
pub const SHADOW: Color32 = Color32::from_rgb(0x00, 0x00, 0x00);
/// Menus, infobulles, toasts : un cran plus clair que la carte dessous
pub const POPUP: Color32 = CARD;

// ---- Texte
pub const TEXT: Color32 = Color32::from_rgb(0xee, 0xf0, 0xf5);
pub const SUB2: Color32 = Color32::from_rgb(0xb3, 0xb9, 0xc7);
/// Le texte le plus discret (une ligne seulement)
pub const SUB: Color32 = Color32::from_rgb(0x8c, 0x93, 0xa3);
/// Pistes, marques désactivées, filets : jamais du texte
pub const MUTED: Color32 = Color32::from_rgb(0x3a, 0x42, 0x56);
pub const DISABLED_TEXT: Color32 = Color32::from_rgb(0x63, 0x6a, 0x80);

// ---- Accents
/// Bleu nuit : interactif, sélectionné, l'action principale, focus
pub const PRIMARY: Color32 = Color32::from_rgb(0x7c, 0x89, 0xff);
pub const PRIMARY_SOFT: Color32 = Color32::from_rgb(0xa3, 0xac, 0xff);
/// Texte et icônes sur un fond bleu
pub const ON_PRIMARY: Color32 = Color32::from_rgb(0x07, 0x0a, 0x12);
pub const PRIMARY_PRESSED: Color32 = Color32::from_rgb(0x5f, 0x6c, 0xe8);
/// Rouge : grave, critique, échec
pub const ROSE: Color32 = Color32::from_rgb(0xff, 0x6b, 0x5e);
pub const ROSE_SOFT: Color32 = Color32::from_rgb(0xff, 0xa3, 0x9a);
/// Or : attention
pub const GOLD: Color32 = Color32::from_rgb(0xe9, 0xc4, 0x6a);
/// Orange : gravité élevée
pub const ORANGE: Color32 = Color32::from_rgb(0xf5, 0x9a, 0x4e);
/// Vert sauge : gravité faible (nommé `BLUE` dans les anciennes pages)
pub const BLUE: Color32 = Color32::from_rgb(0x7f, 0xb0, 0x8f);
/// Vert : corrigé, en ligne (le même vert que la gravité basse, une seule rampe)
pub const GREEN: Color32 = Color32::from_rgb(0x7f, 0xb0, 0x8f);

/// Sauge, pierre (rangée, inconnue), lanterne, case de carte sans faille pertinente
pub const SAGE: Color32 = BLUE;
pub const STONE: Color32 = Color32::from_rgb(0x3a, 0x42, 0x56);
pub const LANTERN: Color32 = Color32::from_rgb(0xf3, 0xc1, 0x5a);
pub const TILE: Color32 = Color32::from_rgb(0x1c, 0x23, 0x33);
/// Texte sur un bouton principal (fond `TEXT`)
pub const ON_TEXT: Color32 = BG;

pub const POSITIVE: Color32 = GREEN;
pub const NEGATIVE: Color32 = ROSE;
pub const WARNING: Color32 = GOLD;

// ---- Cases de la carte : la rampe éteinte, pour que le rouge critique reste la seule couleur vive
pub const MAP_RANG: Color32 = Color32::from_rgb(0x1c, 0x23, 0x33);
pub const MAP_BASSE: Color32 = Color32::from_rgb(0x2a, 0x44, 0x37);
pub const MAP_MOY: Color32 = Color32::from_rgb(0x6b, 0x5a, 0x2c);
pub const MAP_HAUTE: Color32 = Color32::from_rgb(0x8a, 0x52, 0x32);
pub const MAP_CRIT: Color32 = ROSE;

/// La case de carte d'une gravité : la rampe éteinte
pub fn map_cell(s: &str) -> Color32 {
    match s {
        "CRITICAL" => MAP_CRIT,
        "HIGH" => MAP_HAUTE,
        "MEDIUM" => MAP_MOY,
        "LOW" => MAP_BASSE,
        _ => MAP_RANG,
    }
}

// ---- Le dock en verre (la seule surface avec une ombre)
pub const DOCK: Color32 = Color32::from_rgba_premultiplied(15, 19, 31, 214);
pub const DOCK_LINE: Color32 = Color32::from_rgb(0x2a, 0x32, 0x46);
/// L'onglet actif du dock : un aplat clair, le texte en nuit
pub const DOCK_ON: Color32 = Color32::from_rgb(0xe8, 0xea, 0xf0);
/// Bouton principal clair et bouton lanterne (docs/design/atlas.md, Boutons)
pub const BTN_LIGHT: Color32 = Color32::from_rgb(0xe8, 0xea, 0xf0);
pub const ON_BTN_LIGHT: Color32 = Color32::from_rgb(0x0b, 0x0e, 0x14);
pub const ON_LANTERN: Color32 = Color32::from_rgb(0x1a, 0x16, 0x08);

pub const SHADOW_LG: egui::epaint::Shadow =
    egui::epaint::Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_rgba_premultiplied(2, 2, 3, 128) };

// ---- Gravités et priorités (le vocabulaire d'Argonis)

/// Couleur d'une gravité (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
pub fn severity(s: &str) -> Color32 {
    match s {
        "CRITICAL" => ROSE,
        "HIGH" => ORANGE,
        "MEDIUM" => GOLD,
        "LOW" => SAGE,
        _ => SUB,
    }
}

/// Couleur d'un niveau de priorité (`urgent`, `haute`, `moyenne`).
pub fn priority(level: &str) -> Color32 {
    match level {
        "urgent" => ROSE,
        "haute" => ORANGE,
        "moyenne" => GOLD,
        _ => SUB,
    }
}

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

// ---- Typographie

/// Un cran de l'échelle typographique : taille / interligne / graisse
#[derive(Clone, Copy, Debug, PartialEq)]
#[expect(clippy::struct_excessive_bools, reason = "des attributs de texte indépendants, comme ceux d'egui")]
pub struct Type {
    pub size: f32,
    pub line: f32,
    /// Geist `SemiBold` au lieu de Regular
    pub strong: bool,
    /// Geist `SemiBold`, pour les chiffres et les titres
    pub figure: bool,
    /// Capitales, avec `tracking`
    pub caps: bool,
    pub tracking: f32,
    pub mono: bool,
}

impl Type {
    const fn text(size: f32, line: f32, strong: bool) -> Self {
        Self { size, line, strong, figure: false, caps: false, tracking: 0.0, mono: false }
    }
    const fn fig(size: f32, line: f32) -> Self {
        Self { size, line, strong: false, figure: true, caps: false, tracking: 0.0, mono: false }
    }
    pub const fn caps(self, tracking: f32) -> Self {
        Self { caps: true, tracking, ..self }
    }
    pub const fn strong(self) -> Self {
        Self { strong: true, ..self }
    }
    pub const fn mono(self) -> Self {
        Self { mono: true, ..self }
    }
    pub fn font(self) -> FontId {
        if self.mono {
            FontId::monospace(self.size)
        } else if self.figure {
            display_font(self.size)
        } else if self.strong {
            semibold_font(self.size)
        } else {
            FontId::proportional(self.size)
        }
    }
    /// Le texte comme ce cran le dit (casse, approche, interligne), dans `color`
    pub fn rich(self, text: impl Into<String>, color: Color32) -> RichText {
        let t: String = text.into();
        let t = if self.caps { t.to_uppercase() } else { t };
        RichText::new(t).font(self.font()).color(color).extra_letter_spacing(self.tracking).line_height(Some(self.line))
    }
    pub fn format(self, color: Color32) -> egui::TextFormat {
        egui::TextFormat {
            font_id: self.font(),
            color,
            extra_letter_spacing: self.tracking,
            line_height: Some(self.line),
            ..Default::default()
        }
    }
}

/// 11/16 Geist Mono capitales +0.8 : sur-titres, têtes de colonne
pub const T_2XS: Type = Type::text(11.0, 16.0, false).mono().caps(0.8);
/// 11/16 : légendes d'axe
pub const T_AXIS: Type = Type::text(11.0, 16.0, false);
/// 12/16 : sous-valeurs, légendes, pastilles
pub const T_XS: Type = Type::text(12.0, 16.0, false);
/// 13/20 : boutons, onglets
pub const T_13: Type = Type::text(13.0, 20.0, false);
/// 12/16 Geist Mono capitales +0.8 : titres de carte
pub const T_CARD_HEAD: Type = Type::text(12.0, 16.0, false).mono().caps(0.8);
/// 14/20 : corps, cellules de tableau
pub const T_SM: Type = Type::text(14.0, 20.0, false);
/// 16/24 `SemiBold` : titres de bande
pub const T_BASE: Type = Type::text(16.0, 24.0, true);
/// 14/20 : chaque cellule chiffrée
pub const F_SM: Type = Type::fig(14.0, 20.0);
/// 20/28 : grands chiffres
pub const F_MD: Type = Type::fig(20.0, 28.0);
/// 30/36 : titres de page
pub const F_LG: Type = Type { tracking: -0.5, ..Type::fig(30.0, 36.0) };
/// 34/40 : le chiffre vedette d'une page
pub const F_XL: Type = Type { tracking: -0.8, ..Type::fig(34.0, 40.0) };
/// 13/20 Geist Mono : identifiants, versions, coordonnées
pub const T_MONO: Type = Type::text(13.0, 20.0, false).mono();
/// 12/16 Geist Mono
pub const T_MONO_XS: Type = Type::text(12.0, 16.0, false).mono();

pub fn display() -> FontFamily {
    FontFamily::Name("display".into())
}
pub fn display_font(size: f32) -> FontId {
    FontId::new(size, display())
}
/// Geist `SemiBold` : la coupe statique 600 (egui ne choisit pas une instance d'une police variable)
pub fn semibold() -> FontFamily {
    FontFamily::Name("semibold".into())
}
pub fn semibold_font(size: f32) -> FontId {
    FontId::new(size, semibold())
}

// ---- Petits outils de couleur

pub fn lerp(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| num::u8_of((f32::from(x) + (f32::from(y) - f32::from(x)) * t).round());
    Color32::from_rgba_unmultiplied(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()), m(a.a(), b.a()))
}

/// Teinte turquoise derrière un contrôle ou une ligne sélectionnés
pub fn selected_fill() -> Color32 {
    PRIMARY.gamma_multiply(0.11)
}

/// Bordure turquoise d'un contrôle ou d'une carte sélectionnés
pub fn selected_stroke() -> Color32 {
    PRIMARY.gamma_multiply(0.55)
}

/// Teinte d'une couleur sur le fond d'une carte (fond d'une pastille de gravité)
pub fn tint(c: Color32, k: f32) -> Color32 {
    lerp(PANEL, c, k)
}

/// L'anneau de focus (`ring-2`), autour d'une forme de rayon `rad`
pub fn focus_ring(p: &egui::Painter, rect: Rect, rad: u8) {
    p.rect_stroke(
        rect.expand(2.0),
        r(rad + 2),
        Stroke::new(2.0, PRIMARY.gamma_multiply(0.55)),
        egui::StrokeKind::Inside,
    );
}

/// Un filet de 1 px entre deux lignes d'une carte
pub fn divide_h(p: &egui::Painter, x: egui::Rangef, y: f32) {
    let y = p.round_to_pixel_center(y);
    p.hline(x, y, Stroke::new(1.0, DIVIDE));
}

// ---- Polices

/// Geist (texte), Geist `SemiBold` (titres, chiffres), Geist Mono (identifiants), et derrière eux
/// les polices de symboles : deux polices de pictogrammes taillées sur mesure.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::empty();
    let tweaked = |bytes: &'static [u8], scale: f32| {
        egui::FontData::from_static(bytes).tweak(egui::FontTweak { scale, ..Default::default() })
    };
    fonts.font_data.insert(
        "NotoEmoji-Regular".into(),
        std::sync::Arc::new(tweaked(include_bytes!("../../assets/fonts/NotoEmoji-subset.ttf"), 0.81)),
    );
    fonts.font_data.insert(
        "emoji-icon-font".into(),
        std::sync::Arc::new(tweaked(include_bytes!("../../assets/fonts/emoji-icon-font-subset.ttf"), 0.90)),
    );
    let symbols = ["NotoEmoji-Regular".to_owned(), "emoji-icon-font".to_owned()];
    for (name, bytes) in [
        ("geist", &include_bytes!("../../assets/fonts/Geist-Regular.ttf")[..]),
        ("geist_semibold", &include_bytes!("../../assets/fonts/Geist-SemiBold.ttf")[..]),
        ("geist_mono", &include_bytes!("../../assets/fonts/GeistMono-Regular.ttf")[..]),
    ] {
        fonts.font_data.insert(name.into(), std::sync::Arc::new(egui::FontData::from_static(bytes)));
    }
    let chain = |first: &[&str]| -> Vec<String> {
        first.iter().map(ToString::to_string).chain(symbols.iter().cloned()).collect()
    };
    fonts.families.insert(FontFamily::Proportional, chain(&["geist"]));
    fonts.families.insert(FontFamily::Monospace, chain(&["geist_mono", "geist"]));
    fonts.families.insert(display(), chain(&["geist_semibold", "geist"]));
    fonts.families.insert(semibold(), chain(&["geist_semibold", "geist"]));
    ctx.set_fonts(fonts);
}

/// Le style global : couleurs, rayons et états de chaque widget d'egui (boutons, cases, champs,
/// menus), pour que les widgets d'origine ressemblent aux nôtres.
pub fn apply(ctx: &egui::Context) {
    install_fonts(ctx);
    // Toujours sombre, quel que soit le thème du système
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|style| {
        let v = &mut style.visuals;
        *v = egui::Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = POPUP;
        v.window_stroke = Stroke::new(1.0, CONTROL_BORDER);
        v.extreme_bg_color = FIELD;
        v.faint_bg_color = PANEL;
        v.override_text_color = Some(TEXT);
        v.hyperlink_color = PRIMARY;
        v.warn_fg_color = GOLD;
        v.error_fg_color = ROSE;
        v.selection.bg_fill = PRIMARY.gamma_multiply(0.45);
        v.selection.stroke = Stroke::new(1.0, PRIMARY);
        v.widgets.noninteractive.bg_fill = PANEL;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, SUB2);
        v.widgets.inactive.bg_fill = CARD_HI;
        v.widgets.inactive.weak_bg_fill = CARD;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, CONTROL_BORDER);
        v.widgets.inactive.fg_stroke = Stroke::new(1.5, SUB2);
        v.widgets.hovered.bg_fill = HOVER_CTRL;
        v.widgets.hovered.weak_bg_fill = CARD_HI;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_HI);
        v.widgets.hovered.fg_stroke = Stroke::new(1.5, TEXT);
        v.widgets.hovered.expansion = 0.0;
        v.widgets.active.bg_fill = HOVER_CTRL;
        v.widgets.active.weak_bg_fill = HOVER_CTRL;
        v.widgets.active.bg_stroke = Stroke::new(1.0, PRIMARY);
        v.widgets.active.fg_stroke = Stroke::new(1.5, TEXT);
        v.widgets.active.expansion = 0.0;
        v.widgets.open.bg_fill = CARD_HI;
        v.widgets.open.weak_bg_fill = CARD_HI;
        v.widgets.open.bg_stroke = Stroke::new(1.0, selected_stroke());
        v.widgets.open.fg_stroke = Stroke::new(1.5, TEXT);
        v.widgets.open.expansion = 0.0;
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.corner_radius = r(R_MD);
        }
        v.window_corner_radius = r(R_LG);
        v.menu_corner_radius = r(R_LG);
        v.popup_shadow = SHADOW_LG;
        v.window_shadow = egui::epaint::Shadow::NONE;
        v.slider_trailing_fill = true;
        v.interact_cursor = Some(egui::CursorIcon::PointingHand);
        v.indent_has_left_vline = false;
        v.collapsing_header_frame = false;
        v.image_loading_spinners = false;
        style.animation_time = 0.14;
        // Un tableau de bord, pas un document : le texte n'est pas sélectionnable, le pointeur
        // reste une flèche sur les légendes et devient une main sur ce qui se clique.
        style.interaction.selectable_labels = false;
        style.spacing.item_spacing = egui::vec2(S2, S2);
        style.spacing.button_padding = egui::vec2(14.0, 6.0);
        style.spacing.interact_size = egui::vec2(40.0, CONTROL_H);
        style.spacing.menu_margin = egui::Margin::same(num::i8_of(S3));
        style.spacing.window_margin = egui::Margin::same(num::i8_of(S3));
        style.spacing.icon_width = 18.0;
        style.spacing.icon_width_inner = 10.0;
        style.spacing.icon_spacing = S2;
        style.spacing.slider_rail_height = 4.0;
        style.spacing.combo_width = 120.0;
        style.spacing.combo_height = 320.0;
        style.spacing.indent = 18.0;
        style.spacing.tooltip_width = 360.0;
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating_width = 3.0;
        style.spacing.scroll.bar_outer_margin = 4.0;
        style.text_styles.insert(egui::TextStyle::Body, FontId::proportional(14.0));
        style.text_styles.insert(egui::TextStyle::Button, FontId::proportional(13.0));
        style.text_styles.insert(egui::TextStyle::Small, FontId::proportional(12.0));
        style.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(13.0));
        style.text_styles.insert(egui::TextStyle::Heading, display_font(24.0));
        style.visuals.text_cursor.stroke = Stroke::new(1.5, PRIMARY);
    });
}

/// Deux dimensions à partir d'un côté
pub const fn square(s: f32) -> Vec2 {
    Vec2::splat(s)
}
