//! Appairer un serveur : récupérer le QR code (capture, image ou lien), nommer ce poste.

use eframe::egui;

use crate::app::App;
use crate::ui::icons::Icon;
use crate::ui::theme;
use crate::ui::widgets::{self as w, ButtonKind};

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
            w::enter_block(ui, 1, |ui| w::card(ui, |ui| form(app, ui)));
            ui.add_space(theme::S3);
            w::enter_block(ui, 2, security_note);
        });
    });
}

fn step(ui: &mut egui::Ui, n: u32, title: &str) {
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::hover());
        ui.painter().circle_filled(r.center(), 11.0, theme::tint(theme::PRIMARY, 0.18));
        ui.painter().text(
            r.center(),
            egui::Align2::CENTER_CENTER,
            n.to_string(),
            theme::T_XS.strong().font(),
            theme::PRIMARY,
        );
        ui.label(theme::T_BASE.rich(title, theme::TEXT));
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
            ui.add_space(theme::S3);
            egui::Frame::new()
                .fill(theme::INSET)
                .corner_radius(theme::r(theme::R_MD))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    w::key_value(ui, "Instance", |ui| {
                        ui.label(theme::T_SM.strong().rich(&l.name, theme::TEXT));
                    });
                    w::key_value(ui, "Adresse", |ui| {
                        ui.label(theme::T_XS.mono().rich(l.url.as_str(), theme::SUB2));
                    });
                    w::key_value(ui, "Empreinte", |ui| {
                        ui.label(theme::T_XS.mono().rich(format!("{}…{}", &l.pin[..16], &l.pin[48..]), theme::SUB2))
                            .on_hover_text(&l.pin);
                    });
                });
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
