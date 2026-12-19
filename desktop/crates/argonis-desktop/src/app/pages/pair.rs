//! Appairer un serveur : récupérer le QR code (capture, image ou lien), nommer ce poste.

use crate::common::num;
use eframe::egui;

use crate::app::App;
use crate::ui::icons::Icon;
use crate::ui::meta::{self, Opts, Shadow, Sq};
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{motion, theme};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    w::page(ui, |ui| {
        w::enter_block(ui, 0, |ui| {
            w::page_header(
                ui,
                "Nouveau serveur",
                "Appairer un serveur",
                "Dans le dashboard du principal : « Appairer un appareil », ou `sudo argonis device pair`.",
                |_| {},
            );
        });
        ui.vertical_centered(|ui| {
            ui.set_max_width(680.0);
            w::enter_block(ui, 1, |ui| w::card(ui, |ui| fusion(app, ui)));
            ui.add_space(theme::S3);
            w::enter_block(ui, 2, |ui| w::card(ui, |ui| form(app, ui)));
            ui.add_space(theme::S3);
            w::enter_block(ui, 3, security_note);
        });
    });
}

fn step(ui: &mut egui::Ui, n: u32, title: &str) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
        ui.painter().rect_filled(r, 0.0, theme::CARD_HI);
        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, n.to_string(), theme::T_MONO_XS.font(), theme::TEXT);
        ui.label(theme::T_BASE.rich(title, theme::TEXT));
    });
}

/// Ce poste et le serveur : deux carrés écartés tant qu'il n'y a pas de lien, qui se rapprochent
/// quand le lien est lu et fusionnent pendant l'appairage. À côté, l'empreinte du certificat en
/// identicône, pour la comparer d'un coup d'œil avec celle du dashboard.
fn fusion(app: &App, ui: &mut egui::Ui) {
    let link = argonis_client::PairingLink::parse(&app.pair.link).ok();
    let target = if app.pair.busy {
        1.0
    } else if link.is_some() {
        0.88
    } else {
        0.0
    };
    let t = motion::ease(ui.ctx(), ui.scope_id().with("fusion"), target, motion::DATA);
    // Une valeur quantifiée : la scène tient dans le cache pendant l'animation
    let t = (t * 40.0).round() / 40.0;
    let width = ui.available_width();
    let (area, _) = ui.allocate_exact_size(egui::vec2(width, 150.0), egui::Sense::hover());
    let side = 64.0;
    let gap = 150.0 * (1.0 - t) + 2.0;
    let cx = area.width() / 2.0 - if link.is_some() { 70.0 } else { 0.0 };
    let a = egui::Rect::from_min_size(egui::pos2(cx - gap / 2.0 - side, 30.0), egui::vec2(side, side));
    let b = egui::Rect::from_min_size(egui::pos2(cx + gap / 2.0, 30.0), egui::vec2(side, side));
    let squares = [Sq::new(a, theme::TEXT, 0), Sq::new(b, theme::PRIMARY, 0)];
    let opts = Opts { k: 44.0, blend: 32.0, shadow: Some(Shadow { dy: 12.0, ..Default::default() }) };
    meta::paint(ui, area, &squares, &opts);
    let p = ui.painter();
    p.text(
        area.min + egui::vec2(a.center().x, a.bottom() + 26.0),
        egui::Align2::CENTER_CENTER,
        "CE POSTE",
        theme::T_2XS.font(),
        theme::SUB,
    );
    p.text(
        area.min + egui::vec2(b.center().x, b.bottom() + 26.0),
        egui::Align2::CENTER_CENTER,
        link.as_ref().map_or_else(|| "SERVEUR".to_owned(), |l| l.name.to_uppercase()),
        theme::T_2XS.font(),
        theme::SUB,
    );
    let state = if app.pair.busy {
        "Session chiffrée en cours d'établissement…"
    } else if link.is_some() {
        "Lien lu : vérifiez l'empreinte, puis appairez"
    } else {
        "En attente du QR code"
    };
    p.text(area.min + egui::vec2(cx, 10.0), egui::Align2::CENTER_CENTER, state, theme::T_XS.font(), theme::SUB2);
    if let Some(l) = &link {
        let grid = egui::Rect::from_min_size(area.min + egui::vec2(b.right() + 60.0, 22.0), egui::vec2(80.0, 80.0));
        identicon(p, grid, &l.pin);
        p.text(
            egui::pos2(grid.center().x, grid.bottom() + 14.0),
            egui::Align2::CENTER_CENTER,
            "EMPREINTE",
            theme::T_2XS.font(),
            theme::SUB,
        );
    }
}

/// L'empreinte en 8 × 8 cases, symétrique : la moitié gauche lue dans les octets, recopiée en
/// miroir ; la couleur tirée des premiers octets.
pub fn identicon(p: &egui::Painter, rect: egui::Rect, hex: &str) {
    let bytes: Vec<u8> =
        (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
    let Some((&first, bits)) = bytes.split_first().filter(|_| bytes.len() >= 8) else { return };
    let palette = [theme::PRIMARY, theme::GREEN, theme::GOLD, theme::ORANGE, theme::SAGE, theme::ROSE_SOFT];
    let ink = palette.get(usize::from(first) % palette.len()).copied().unwrap_or(theme::PRIMARY);
    p.rect_filled(rect, 0.0, theme::INSET);
    let c = rect.width() / 8.0;
    for y in 0..8 {
        for x in 0..4 {
            let bit = bits.get((y * 4 + x) / 8).map_or(0, |b| (b >> ((y * 4 + x) % 8)) & 1);
            if bit == 1 {
                for xx in [x, 7 - x] {
                    let r = egui::Rect::from_min_size(
                        rect.min + egui::vec2(num::f32_of(xx) * c, num::f32_of(y) * c),
                        egui::vec2(c, c),
                    );
                    p.rect_filled(r, 0.0, ink);
                }
            }
        }
    }
}

/// Ce que dit le lien collé : l'instance, son adresse et l'empreinte de son certificat
fn link_preview(ui: &mut egui::Ui, l: &argonis_client::PairingLink) {
    ui.add_space(theme::S3);
    w::inset_box(ui, egui::Margin::same(14), theme::R_MD, |ui| {
        ui.set_width(ui.available_width());
        w::key_value(ui, "Instance", |ui| {
            ui.label(theme::T_SM.strong().rich(&l.name, theme::TEXT));
        });
        w::key_value(ui, "Adresse", |ui| {
            ui.label(theme::T_XS.mono().rich(l.url.as_str(), theme::SUB2));
        });
        w::key_value(ui, "Empreinte", |ui| {
            ui.label(theme::T_XS.mono().rich(
                format!("{}…{}", l.pin.get(..16).unwrap_or_default(), l.pin.get(48..).unwrap_or_default()),
                theme::SUB2,
            ))
            .on_hover_text(&l.pin);
        });
    });
}

fn form(app: &mut App, ui: &mut egui::Ui) {
    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
        step(ui, 1, "Récupérer le QR code");
        ui.add_space(theme::S2);
        ui.label(theme::T_XS.rich(
            "Un QR code s'affiche avec un code à usage unique valable 10 minutes. Faites-en une capture d'écran \
             (Impr. écran, ou Win+Maj+S sous Windows), puis collez-la ici.",
            theme::SUB,
        ));
        ui.add_space(theme::S2);
        let busy = app.pair.decoding || app.pair.busy;
        w::toolbar(ui, |ui| {
            if w::button_ex(ui, Some(Icon::Image), "Coller une capture ou le lien", ButtonKind::Secondary, !busy)
                .clicked()
            {
                app.paste_qr();
            }
            if w::button_ex(ui, Some(Icon::Link), "Ouvrir une image…", ButtonKind::Secondary, !busy).clicked() {
                app.open_qr_image();
            }
            if app.pair.decoding {
                w::loading(ui, "Lecture du QR code…");
            }
        });
        ui.add_space(theme::S3);
        ui.label(theme::T_XS.rich("ou collez le lien argonis://pair affiché sous le QR code :", theme::SUB));
        ui.add_space(theme::S1);
        ui.add(
            egui::TextEdit::multiline(&mut app.pair.link)
                .hint_text(theme::T_SM.mono().rich("argonis://pair?v=1&url=…", theme::DISABLED_TEXT))
                .desired_rows(3)
                .desired_width(f32::INFINITY)
                .margin(egui::Margin::same(10))
                .font(theme::T_XS.mono().font()),
        );

        ui.add_space(theme::S4);
        step(ui, 2, "Nommer ce poste");
        ui.add_space(theme::S2);
        w::text_field(ui, &mut app.pair.device_name, "Nom de ce poste", ui.available_width());
        ui.label(theme::T_XS.rich("Ce nom apparaîtra dans la liste des appareils du dashboard.", theme::SUB));

        if let Ok(l) = argonis_client::PairingLink::parse(&app.pair.link) {
            link_preview(ui, &l);
        }

        if let Some(e) = app.pair.error.clone() {
            ui.add_space(theme::S3);
            w::error_banner(ui, &e, None);
        }

        ui.add_space(theme::S4);
        ui.horizontal(|ui| {
            let can = !app.pair.busy && !app.pair.link.trim().is_empty();
            if w::button_ex(ui, Some(Icon::Shield), "Appairer", ButtonKind::Primary, can).clicked() {
                app.start_pairing();
            }
            if app.pair.busy {
                w::loading(ui, "Génération de la clé et envoi…");
            }
        });
    });
}

fn security_note(ui: &mut egui::Ui) {
    ui.horizontal_top(|ui| {
        w::icon_square(ui, Icon::Lock, 14.0, theme::SUB);
        ui.add(
            egui::Label::new(theme::T_XS.rich(
                "La clé de ce poste (age hybride post-quantique ML-KEM-768 + X25519) est générée ici et ne le quitte \
                 jamais : seule sa partie publique est envoyée. La connexion se fait en TLS 1.3 avec échange de clés \
                 X25519MLKEM768, vers le seul certificat dont l'empreinte est dans le QR code.",
                theme::SUB,
            ))
            .wrap(),
        );
    });
}
