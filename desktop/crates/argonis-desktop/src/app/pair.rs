//! Appairer un serveur, et ce qu'on voit d'un serveur qui n'est pas (encore) lisible : en
//! attente de confirmation, refusé ou révoqué.

use argonis_client::Profile;
use argonis_client::model::DeviceStatus;
use argonis_client::pairing::format_verification;
use eframe::egui;

use super::App;
use crate::common::num;
use crate::ui::icons::Icon;
use crate::ui::meta::{self, Opts, Shadow, Sq};
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{motion, states, theme};

/// Une colonne centrée, défilante, à la largeur d'un formulaire
fn column(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
        ui.add_space(theme::S5);
        ui.vertical_centered(|ui| {
            ui.set_max_width(640.0_f32.min(ui.available_width() - 40.0));
            add(ui);
        });
        ui.add_space(theme::S5);
    });
}

fn card(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::same(18)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
}

fn heading(ui: &mut egui::Ui, title: &str, sub: &str) {
    ui.label(theme::F_MD.rich(title, theme::TEXT));
    ui.label(theme::T_XS.rich(sub, theme::SUB));
    ui.add_space(theme::S4);
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    column(ui, |ui| {
        heading(
            ui,
            "Appairer un serveur",
            "Dans le dashboard du principal : « Appairer un appareil », ou `sudo argonis device pair`.",
        );
        card(ui, |ui| fusion(app, ui));
        ui.add_space(theme::S3);
        card(ui, |ui| form(app, ui));
        ui.add_space(theme::S3);
        security_note(ui);
    });
}

/// Rend l'identifiant du serveur ouvert quand on peut le lire. Sinon peint l'état qui en tient
/// lieu et rend `None`.
pub fn gate(app: &mut App, ui: &mut egui::Ui) -> Option<String> {
    let Some(p) = app.current.clone().and_then(|id| app.profile(&id).cloned()) else {
        let empty = ("Aucun serveur", "Appairez un principal Argonis pour consulter ses failles.");
        if states::empty(ui, Icon::Server, empty, &["Appairer un serveur"]).is_some() {
            app.pairing = true;
        }
        return None;
    };
    match p.status {
        DeviceStatus::Pending => {
            column(ui, |ui| pending(ui, &p));
            None
        }
        DeviceStatus::Rejected | DeviceStatus::Revoked => {
            refused(app, ui, &p);
            None
        }
        DeviceStatus::Approved => Some(p.device_id),
    }
}

fn pending(ui: &mut egui::Ui, p: &Profile) {
    heading(ui, "Confirmez ce poste dans le dashboard", &format!("{} · {}", p.label(), p.url));
    card(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.label(theme::T_SM.rich("Même code ? Confirmez. Sinon, refusez.", theme::SUB)).on_hover_text(
                "Un code différent veut dire que quelqu'un s'est interposé entre ce poste et le serveur.",
            );
            ui.add_space(theme::S4);
            egui::Frame::new().fill(theme::INSET).inner_margin(egui::Margin::symmetric(32, 16)).show(ui, |ui| {
                ui.label(theme::F_XL.rich(format_verification(&p.verification), theme::PRIMARY));
            });
            ui.add_space(theme::S4);
            ui.label(theme::T_13.rich("En attente de confirmation…", theme::SUB2))
                .on_hover_text(format!("Ce poste s'appelle « {} » dans le dashboard", p.device_name));
        });
    });
}

fn refused(app: &mut App, ui: &mut egui::Ui, p: &Profile) {
    let title =
        if p.status == DeviceStatus::Rejected { "L'appairage a été refusé" } else { "Ce poste a été révoqué" };
    let hint = format!("{} n'accepte plus la clé de ce poste.", p.label());
    // Un seul geste : oublier ce serveur et repartir sur l'appairage
    match states::empty(ui, Icon::Warning, (title, &hint), &["Appairer à nouveau", "Oublier ce serveur"]) {
        Some(0) => app.pair_again(&p.device_id),
        Some(_) => app.forget(&p.device_id),
        None => {}
    }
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
        link.as_ref().map_or_else(|| "SERVEUR".to_owned(), |l| crate::common::text::line(&l.name).to_uppercase()),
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
fn key_value(ui: &mut egui::Ui, name: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(90.0, 16.0), egui::Sense::hover());
        let g = w::galley(ui, theme::T_XS, name, theme::SUB, 90.0);
        ui.painter().galley(egui::pos2(rect.left(), rect.center().y - g.size().y / 2.0), g, theme::SUB);
        add(ui);
    });
}

fn link_preview(ui: &mut egui::Ui, l: &argonis_client::PairingLink) {
    ui.add_space(theme::S3);
    egui::Frame::new().fill(theme::INSET).inner_margin(egui::Margin::same(14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        key_value(ui, "Instance", |ui| {
            ui.label(theme::T_SM.strong().rich(crate::common::text::line(&l.name), theme::TEXT));
        });
        key_value(ui, "Adresse", |ui| {
            ui.label(theme::T_XS.mono().rich(l.url.as_str(), theme::SUB2));
        });
        key_value(ui, "Empreinte", |ui| {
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
        ui.label(theme::T_XS.rich("Collez une capture du QR code, ou son lien. Il vaut 10 minutes.", theme::SUB))
            .on_hover_text("Capture d'écran : Impr. écran, ou Win+Maj+S sous Windows.");
        ui.add_space(theme::S2);
        let busy = app.pair.decoding || app.pair.busy;
        ui.horizontal_wrapped(|ui| {
            if w::button_ex(ui, Some(Icon::Image), "Coller une capture ou le lien", ButtonKind::Secondary, !busy)
                .clicked()
            {
                app.paste_qr();
            }
            if w::button_ex(ui, Some(Icon::Link), "Ouvrir une image…", ButtonKind::Secondary, !busy).clicked() {
                app.open_qr_image();
            }
            if app.pair.decoding {
                ui.label(theme::T_13.rich("Lecture du QR code…", theme::SUB2));
            }
        });
        ui.add_space(theme::S3);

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
        w::text_field(ui, &mut app.pair.device_name, "Nom de ce poste", ui.available_width())
            .on_hover_text("Le nom de ce poste dans la liste des appareils du dashboard");

        if let Ok(l) = argonis_client::PairingLink::parse(&app.pair.link) {
            link_preview(ui, &l);
        }

        if let Some(e) = app.pair.error.clone() {
            ui.add_space(theme::S3);
            // Le détail technique, pour qui veut chercher plus loin
            let r = ui.scope(|ui| states::banner(ui, crate::table::Tone::Danger, &e, None)).response;
            if let Some(d) = &app.pair.detail {
                r.on_hover_text(d);
            }
        }

        ui.add_space(theme::S4);
        ui.horizontal(|ui| {
            let can = !app.pair.busy && !app.pair.link.trim().is_empty();
            if w::button_ex(ui, Some(Icon::Shield), "Appairer", ButtonKind::Primary, can).clicked() {
                app.start_pairing();
            }
            if app.pair.busy {
                ui.label(theme::T_13.rich("Génération de la clé et envoi…", theme::SUB2));
            }
        });
    });
}

fn security_note(ui: &mut egui::Ui) {
    // Une ligne ; le détail cryptographique au survol
    let r = ui.horizontal_top(|ui| {
        w::icon_square(ui, Icon::Lock, 14.0, theme::SUB);
        ui.label(theme::T_XS.rich("La clé de ce poste ne le quitte jamais.", theme::SUB));
    });
    r.response.on_hover_text(
        "Clé age hybride post-quantique (ML-KEM-768 + X25519), générée ici : seule sa partie publique est \
         envoyée. Connexion TLS 1.3 avec échange de clés X25519MLKEM768, vers le seul certificat dont \
         l'empreinte est dans le QR code.",
    );
}
