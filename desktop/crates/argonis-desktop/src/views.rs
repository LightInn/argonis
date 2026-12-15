//! Écrans de l'application.

use argonis_client::model::{DeviceStatus, Finding, SEVERITIES, Summary, Target, Vuln};
use argonis_client::pairing::format_verification;
use eframe::egui::{self, Align, Layout, RichText, Sense, Stroke};
use egui_extras::{Column, TableBuilder};

use crate::app::{App, Screen, Tab};
use crate::theme::{self, muted};
use crate::time;

pub fn root(app: &mut App, ui: &mut egui::Ui) {
    egui::Panel::left("servers")
        .exact_size(230.0)
        .frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(12)))
        .show(ui, |ui| sidebar(app, ui));

    if let Some((msg, _)) = &app.notice {
        let msg = msg.clone();
        egui::Panel::bottom("notice")
            .frame(egui::Frame::new().fill(theme::CARD).inner_margin(egui::Margin::symmetric(16, 8)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(&msg);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Fermer").clicked() {
                            app.notice = None;
                        }
                    });
                });
            });
    }

    let screen = match &app.screen {
        Screen::Pair => None,
        Screen::Server(id) => Some(id.clone()),
    };
    match screen {
        None => {
            egui::CentralPanel::default_margins().show(ui, |ui| pair_screen(app, ui));
        }
        Some(id) => server_screen(app, ui, &id),
    }
}

fn status_dot(st: DeviceStatus) -> (egui::Color32, &'static str) {
    match st {
        DeviceStatus::Approved => (theme::OK, "connecté"),
        DeviceStatus::Pending => (theme::WARN, "en attente"),
        DeviceStatus::Rejected => (theme::DANGER, "refusé"),
        DeviceStatus::Revoked => (theme::DANGER, "révoqué"),
    }
}

fn sidebar(app: &mut App, ui: &mut egui::Ui) {
    ui.add_space(4.0);
    ui.label(RichText::new("ARGONIS").size(20.0).strong().color(theme::TEXT));
    ui.label(muted("Veille des vulnérabilités"));
    ui.add_space(16.0);
    ui.label(muted("SERVEURS").size(11.0));
    ui.add_space(2.0);

    let mut clicked = None;
    for p in &app.profiles {
        let selected = matches!(&app.screen, Screen::Server(id) if *id == p.device_id);
        let (color, label) = status_dot(p.status);
        let frame = egui::Frame::new()
            .fill(if selected { theme::CARD } else { egui::Color32::TRANSPARENT })
            .stroke(if selected { Stroke::new(1.0, theme::BORDER) } else { Stroke::NONE })
            .corner_radius(6)
            .inner_margin(egui::Margin::symmetric(10, 8));
        let r = frame
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    theme::dot(ui, color);
                    ui.label(RichText::new(&p.name).strong());
                });
                ui.label(muted(label).size(11.0));
            })
            .response
            .interact(Sense::click());
        if r.clicked() {
            clicked = Some(p.device_id.clone());
        }
        r.on_hover_text(&p.url);
    }
    if let Some(id) = clicked {
        app.select(&id);
    }

    ui.add_space(8.0);
    let pairing = matches!(app.screen, Screen::Pair);
    if ui
        .add(
            egui::Button::new("+  Appairer un serveur")
                .selected(pairing)
                .min_size(egui::vec2(ui.available_width(), 30.0)),
        )
        .clicked()
    {
        app.screen = Screen::Pair;
    }

    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        ui.label(muted(format!("Argonis Desktop {}", env!("CARGO_PKG_VERSION"))).size(11.0));
        if app.demo.is_some() {
            ui.label(RichText::new("MODE DÉMONSTRATION").color(theme::WARN).size(11.0).strong());
        }
    });
}

// ---- Appairage ----

fn pair_screen(app: &mut App, ui: &mut egui::Ui) {
    ui.add_space(24.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(620.0);
        ui.label(RichText::new("Appairer un serveur Argonis").size(24.0).strong());
        ui.add_space(4.0);
        ui.label(muted(
            "Dans le dashboard du principal, cliquez sur « Appairer un appareil » (ou lancez `sudo argonis device pair`). \
             Un QR code s'affiche avec un code à usage unique valable 10 minutes.",
        ));
        ui.add_space(18.0);
    });

    ui.vertical_centered(|ui| {
        ui.set_max_width(620.0);
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(Layout::top_down(Align::Min), |ui| pair_form(app, ui));
        });
        ui.add_space(14.0);
        ui.label(
            muted(
                "La clé de ce poste (age hybride post-quantique ML-KEM-768 + X25519) est générée ici et ne le quitte jamais. \
                 Seule sa partie publique est envoyée. La connexion se fait en TLS 1.3 avec échange de clés X25519MLKEM768, \
                 vers le seul certificat dont l'empreinte est dans le QR code.",
            )
            .size(12.0),
        );
    });
}

fn pair_form(app: &mut App, ui: &mut egui::Ui) {
    theme::heading(ui, "1. Récupérer le QR code");
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        let busy = app.pair.decoding || app.pair.busy;
        if ui
            .add_enabled(!busy, egui::Button::new("Coller une capture ou le lien"))
            .on_hover_text(
                "Faites une capture d'écran du QR code (Impr. écran, ou Win+Maj+S sous Windows), puis collez-la ici.",
            )
            .clicked()
        {
            app.paste_qr();
        }
        if ui.add_enabled(!busy, egui::Button::new("Ouvrir une image…")).clicked() {
            app.open_qr_image();
        }
        if app.pair.decoding {
            ui.spinner();
        }
    });
    ui.add_space(8.0);
    ui.label(muted("ou collez le lien argonis://pair affiché sous le QR code :").size(12.0));
    ui.add(
        egui::TextEdit::multiline(&mut app.pair.link)
            .hint_text("argonis://pair?v=1&url=…")
            .desired_rows(3)
            .desired_width(f32::INFINITY)
            .font(egui::TextStyle::Monospace),
    );

    ui.add_space(14.0);
    theme::heading(ui, "2. Nommer ce poste");
    ui.add_space(4.0);
    ui.add(egui::TextEdit::singleline(&mut app.pair.device_name).desired_width(f32::INFINITY).char_limit(64));
    ui.label(muted("Ce nom apparaîtra dans la liste des appareils du dashboard.").size(12.0));

    if let Ok(l) = argonis_client::PairingLink::parse(&app.pair.link) {
        ui.add_space(10.0);
        egui::Frame::new().fill(theme::BG).corner_radius(6).inner_margin(10).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Grid::new("link").num_columns(2).spacing([12.0, 4.0]).show(ui, |ui| {
                ui.label(muted("Instance"));
                ui.label(RichText::new(&l.name).strong());
                ui.end_row();
                ui.label(muted("Adresse"));
                ui.label(RichText::new(l.url.as_str()).monospace());
                ui.end_row();
                ui.label(muted("Empreinte"));
                ui.label(RichText::new(format!("{}…{}", &l.pin[..16], &l.pin[48..])).monospace().size(12.0))
                    .on_hover_text(&l.pin);
                ui.end_row();
            });
        });
    }

    if let Some(e) = &app.pair.error {
        ui.add_space(10.0);
        ui.label(RichText::new(e).color(theme::DANGER));
    }

    ui.add_space(14.0);
    ui.horizontal(|ui| {
        let can = !app.pair.busy && !app.pair.link.trim().is_empty();
        if ui
            .add_enabled(
                can,
                egui::Button::new(RichText::new("Appairer").strong())
                    .fill(theme::ACCENT.gamma_multiply(0.7))
                    .min_size(egui::vec2(120.0, 32.0)),
            )
            .clicked()
        {
            app.start_pairing();
        }
        if app.pair.busy {
            ui.spinner();
            ui.label(muted("Génération de la clé et envoi…"));
        }
    });
}

// ---- Serveur ----

fn server_screen(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let Some(p) = app.profile(id).cloned() else {
        app.screen = Screen::Pair;
        return;
    };

    let detail_open = app.views.get(id).is_some_and(|v| v.vuln.is_some() || v.vuln_loading);
    if detail_open {
        egui::Panel::right("vuln")
            .default_size(440.0)
            .size_range(340.0..=720.0)
            .resizable(true)
            .frame(
                egui::Frame::new()
                    .fill(theme::PANEL)
                    .inner_margin(egui::Margin::same(16))
                    .stroke(Stroke::new(1.0, theme::BORDER)),
            )
            .show(ui, |ui| vuln_panel(app, ui, id));
    }

    egui::CentralPanel::default_margins().show(ui, |ui| {
        header(app, ui, &p);
        ui.add_space(6.0);
        match p.status {
            DeviceStatus::Pending => pending(ui, &p),
            DeviceStatus::Rejected | DeviceStatus::Revoked => refused(app, ui, &p),
            DeviceStatus::Approved => approved(app, ui, id),
        }
    });
}

fn header(app: &mut App, ui: &mut egui::Ui, p: &argonis_client::Profile) {
    let id = p.device_id.clone();
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(&p.name).size(22.0).strong());
            let v = app.view(&id);
            let mut line = p.url.clone();
            if let Some(s) = &v.summary {
                line.push_str(&format!("  ·  mis à jour {}", time::ago(&s.generated_at)));
            }
            ui.label(muted(line).size(12.0));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let v = app.view(&id);
            if v.confirm_forget {
                if ui.button(RichText::new("Confirmer l'oubli").color(theme::DANGER)).clicked() {
                    app.forget(&id);
                }
                if ui.button("Annuler").clicked() {
                    app.view(&id).confirm_forget = false;
                }
            } else if ui
                .button("Oublier ce serveur")
                .on_hover_text("Révoque ce poste sur le serveur et supprime sa clé locale.")
                .clicked()
            {
                v.confirm_forget = true;
            }
            if p.status == DeviceStatus::Approved {
                let v = app.view(&id);
                let busy = v.loading > 0 || v.connecting;
                if ui.add_enabled(!busy, egui::Button::new("Actualiser")).clicked() {
                    app.refresh(&id);
                }
                if busy {
                    ui.spinner();
                }
                if let Some(c) = &app.view(&id).conn {
                    let exp = c.lock().map(|c| c.expires_at.clone()).unwrap_or_default();
                    ui.label(RichText::new("Session chiffrée").color(theme::OK).size(12.0)).on_hover_text(format!(
                        "Défi age réussi, jeton valable jusqu'à {exp} (UTC), renouvelé automatiquement."
                    ));
                }
            }
        });
    });
    if let Some(e) = app.view(&id).error.clone()
        && p.status == DeviceStatus::Approved
    {
        ui.horizontal(|ui| {
            ui.label(RichText::new(e.clone()).color(theme::DANGER));
            if ui.small_button("Réessayer").clicked() {
                app.view(&id).error = None;
                app.connect(&id);
            }
        });
    }
    ui.separator();
}

fn pending(ui: &mut egui::Ui, p: &argonis_client::Profile) {
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(560.0);
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Confirmez ce poste dans le dashboard").size(18.0).strong());
                ui.add_space(8.0);
                ui.label(muted(
                    "Vérifiez que le dashboard affiche exactement le même code, puis cliquez sur « Confirmer ».",
                ));
                ui.add_space(18.0);
                ui.label(
                    RichText::new(format_verification(&p.verification))
                        .size(46.0)
                        .monospace()
                        .strong()
                        .color(theme::ACCENT),
                );
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - 220.0).max(0.0) / 2.0);
                    ui.spinner();
                    ui.label(muted("En attente de confirmation…"));
                });
                ui.add_space(8.0);
                ui.label(muted(format!("Poste « {} »", p.device_name)).size(12.0));
                ui.label(
                    muted("Si les codes diffèrent, refusez dans le dashboard : quelqu'un s'est interposé.").size(12.0),
                );
            });
        });
    });
}

fn refused(app: &mut App, ui: &mut egui::Ui, p: &argonis_client::Profile) {
    ui.add_space(40.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(520.0);
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                let t = if p.status == DeviceStatus::Rejected { "L'appairage a été refusé" } else { "Ce poste a été révoqué" };
                ui.label(RichText::new(t).size(18.0).strong().color(theme::DANGER));
                ui.add_space(8.0);
                ui.label(muted("Le serveur n'acceptera plus la clé de ce poste. Supprimez-le puis appairez-le à nouveau si besoin."));
                ui.add_space(12.0);
                if ui.button("Supprimer de la liste").clicked() {
                    app.forget(&p.device_id);
                }
            });
        });
    });
}

fn approved(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let (tab, has_summary, n) = {
        let v = app.view(id);
        (v.tab, v.summary.is_some(), v.summary.as_ref().map(|s| s.counts.total()).unwrap_or(0))
    };
    if !has_summary {
        ui.add_space(40.0);
        ui.vertical_centered(|ui| {
            ui.spinner();
            ui.label(muted("Ouverture de la session (défi age)…"));
        });
        return;
    }
    ui.horizontal(|ui| {
        let v = app.view(id);
        ui.selectable_value(&mut v.tab, Tab::Overview, RichText::new("Vue d'ensemble").size(15.0));
        ui.selectable_value(&mut v.tab, Tab::Findings, RichText::new(format!("Failles  {n}")).size(15.0));
    });
    ui.add_space(8.0);
    match tab {
        Tab::Overview => overview(app, ui, id),
        Tab::Findings => findings(app, ui, id),
    }
}

fn overview(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let Some(s) = app.view(id).summary.clone() else {
        return;
    };
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        // Compteurs par sévérité : un clic ouvre la liste filtrée.
        let mut go: Option<(String, bool)> = None;
        ui.columns(6, |cols| {
            for (i, sev) in SEVERITIES.iter().enumerate() {
                let r = stat_card(&mut cols[i], theme::severity_plural(sev), s.counts.get(sev), theme::severity(sev));
                if r.clicked() {
                    go = Some((sev.to_string(), false));
                }
            }
            let r = stat_card(&mut cols[5], "Corrigeables", s.counts.fixable, theme::OK);
            if r.clicked() {
                go = Some((String::new(), true));
            }
        });
        if let Some((sev, fixable)) = go {
            let v = app.view(id);
            v.filter.severity = sev;
            v.filter.fixable_only = fixable;
            v.filter.target.clear();
            v.tab = Tab::Findings;
            app.load_findings(id);
        }

        if s.urgent > 0 || s.exploited > 0 {
            ui.add_space(10.0);
            let r = theme::card()
                .stroke(Stroke::new(1.0, theme::DANGER.gamma_multiply(0.6)))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("{} à traiter en urgence", s.urgent))
                                .color(theme::DANGER)
                                .strong()
                                .size(15.0),
                        );
                        ui.label(muted(format!("·  {} exploitées activement (catalogue KEV de la CISA)", s.exploited)));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| ui.label(muted("Voir la liste")));
                    });
                })
                .response
                .interact(Sense::click());
            if r.clicked() {
                let v = app.view(id);
                v.filter = argonis_client::model::FindingFilter {
                    priority: "urgent".into(),
                    limit: v.filter.limit,
                    ..Default::default()
                };
                v.tab = Tab::Findings;
                app.load_findings(id);
            }
        }
        if s.dismissed > 0 {
            ui.add_space(6.0);
            let r = ui
                .add(egui::Label::new(muted(format!(
                    "{} constat(s) écarté(s) dans le dashboard (faux positifs, risques acceptés, reports) ne sont pas comptés.",
                    s.dismissed
                )).size(12.0)).sense(Sense::click()))
                .on_hover_text("Voir les constats écartés");
            if r.clicked() {
                let v = app.view(id);
                v.filter = argonis_client::model::FindingFilter { dismissed: true, limit: v.filter.limit, ..Default::default() };
                v.tab = Tab::Findings;
                app.load_findings(id);
            }
        }
        ui.add_space(14.0);
        nodes(ui, &s);
        ui.add_space(14.0);
        if let Some(t) = targets(ui, &s) {
            let v = app.view(id);
            v.filter = argonis_client::model::FindingFilter { target: t, limit: v.filter.limit, ..Default::default() };
            v.tab = Tab::Findings;
            app.load_findings(id);
        }
    });
}

fn stat_card(ui: &mut egui::Ui, label: &str, n: u32, color: egui::Color32) -> egui::Response {
    let r = theme::card()
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(muted(label).size(12.0));
            ui.label(RichText::new(n.to_string()).size(30.0).strong().color(if n == 0 { theme::MUTED } else { color }));
        })
        .response
        .interact(Sense::click());
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r
}

fn nodes(ui: &mut egui::Ui, s: &Summary) {
    theme::card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            theme::heading(ui, "Machines");
            if let Some(ls) = &s.last_scan {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let ok = ls.status.is_empty() || ls.status == "ok";
                    let t = format!(
                        "dernière analyse {} {}",
                        time::ago(&ls.finished_at),
                        if ok { "" } else { "(en échec)" }
                    );
                    ui.label(RichText::new(t).color(if ok { theme::MUTED } else { theme::DANGER }).size(12.0))
                        .on_hover_text(&ls.message);
                });
            }
        });
        ui.add_space(6.0);
        if s.nodes.is_empty() {
            ui.label(muted("Aucune machine n'a encore envoyé d'inventaire."));
            return;
        }
        egui::Grid::new("nodes").num_columns(5).striped(true).spacing([24.0, 6.0]).show(ui, |ui| {
            for h in ["Machine", "Rôle", "Dernier envoi", "Cibles", "Version"] {
                ui.label(muted(h).size(12.0));
            }
            ui.end_row();
            for n in &s.nodes {
                ui.horizontal(|ui| {
                    let c = if n.revoked {
                        theme::DANGER
                    } else if n.silent {
                        theme::WARN
                    } else {
                        theme::OK
                    };
                    theme::dot(ui, c);
                    ui.label(RichText::new(&n.name).strong());
                });
                ui.label(if n.role == "primary" {
                    "principal"
                } else if n.role == "secondary" {
                    "secondaire"
                } else {
                    &n.role
                });
                let mut seen = RichText::new(time::ago(&n.last_seen));
                if n.silent {
                    seen = seen.color(theme::WARN);
                }
                let r = ui.label(seen);
                if n.silent {
                    r.on_hover_text("Cette machine ne donne plus de nouvelles.");
                }
                ui.label(n.targets.to_string());
                ui.label(muted(&n.version));
                ui.end_row();
            }
        });
    });
}

/// Tableau des cibles ; renvoie l'identifiant de la cible cliquée.
fn targets(ui: &mut egui::Ui, s: &Summary) -> Option<String> {
    let mut clicked = None;
    theme::card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        theme::heading(ui, "Applications et hôtes");
        ui.label(muted("Cliquez sur une ligne pour voir ses failles.").size(12.0));
        ui.add_space(6.0);
        if s.targets.is_empty() {
            ui.label(muted("Rien d'inventorié pour l'instant : la première analyse n'est peut-être pas terminée."));
            return;
        }
        let mut rows: Vec<&Target> = s.targets.iter().collect();
        rows.sort_by(|a, b| {
            (b.counts.critical, b.counts.high, b.counts.total())
                .cmp(&(a.counts.critical, a.counts.high, a.counts.total()))
                .then(a.name.cmp(&b.name))
        });
        TableBuilder::new(ui)
            .id_salt("targets")
            .striped(true)
            .sense(Sense::click())
            .vscroll(false)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::remainder().at_least(180.0))
            .column(Column::auto().at_least(90.0))
            .column(Column::auto().at_least(70.0))
            .column(Column::auto().at_least(60.0))
            .columns(Column::exact(34.0), 5)
            .header(22.0, |mut h| {
                for t in ["Application", "Projet", "Machine", "Paquets"] {
                    h.col(|ui| {
                        ui.label(muted(t).size(12.0));
                    });
                }
                for sev in SEVERITIES {
                    h.col(|ui| {
                        ui.label(
                            RichText::new(theme::severity_label(sev).chars().next().unwrap_or('?').to_string())
                                .color(theme::severity(sev))
                                .size(12.0)
                                .strong(),
                        )
                        .on_hover_text(theme::severity_plural(sev));
                    });
                }
            })
            .body(|mut body| {
                for t in rows {
                    body.row(38.0, |mut row| {
                        row.col(|ui| {
                            ui.vertical(|ui| {
                                ui.label(RichText::new(t.display_name()).strong());
                                let mut sub = if t.kind == "host" { "hôte".to_owned() } else { t.image.clone() };
                                if !t.public_ports.is_empty() {
                                    sub.push_str(&format!("  ·  exposé : {}", t.public_ports.join(", ")));
                                }
                                ui.label(muted(sub).size(11.0));
                            });
                        });
                        row.col(|ui| {
                            ui.label(t.project());
                        });
                        row.col(|ui| {
                            ui.label(&t.node);
                        });
                        row.col(|ui| {
                            ui.label(muted(t.packages.to_string()));
                        });
                        for sev in SEVERITIES {
                            row.col(|ui| theme::count(ui, t.counts.get(sev), sev));
                        }
                        if row.response().clicked() {
                            clicked = Some(t.id.clone());
                        }
                    });
                }
            });
    });
    clicked
}

fn findings(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let targets: Vec<(String, String)> = app
        .view(id)
        .summary
        .as_ref()
        .map(|s| s.targets.iter().map(|t| (t.id.clone(), format!("{} ({})", t.display_name(), t.node))).collect())
        .unwrap_or_default();

    // Barre de filtres.
    let mut changed = false;
    let mut immediate = false;
    {
        let v = app.view(id);
        ui.horizontal_wrapped(|ui| {
            let r = ui.add(
                egui::TextEdit::singleline(&mut v.filter.query)
                    .hint_text("Rechercher : faille, CVE, paquet…")
                    .desired_width(260.0),
            );
            changed |= r.changed();
            let sev_text = if v.filter.severity.is_empty() {
                "Toutes sévérités"
            } else {
                theme::severity_plural(&v.filter.severity)
            };
            egui::ComboBox::from_id_salt("sev").selected_text(sev_text).show_ui(ui, |ui| {
                immediate |= ui.selectable_value(&mut v.filter.severity, String::new(), "Toutes sévérités").changed();
                for s in SEVERITIES {
                    immediate |=
                        ui.selectable_value(&mut v.filter.severity, s.to_string(), theme::severity_plural(s)).changed();
                }
            });
            let tgt_text = targets
                .iter()
                .find(|(t, _)| *t == v.filter.target)
                .map(|(_, n)| n.as_str())
                .unwrap_or("Toutes les applications");
            egui::ComboBox::from_id_salt("target").width(240.0).selected_text(tgt_text).show_ui(ui, |ui| {
                immediate |=
                    ui.selectable_value(&mut v.filter.target, String::new(), "Toutes les applications").changed();
                for (t, n) in &targets {
                    immediate |= ui.selectable_value(&mut v.filter.target, t.clone(), n).changed();
                }
            });
            let prio_text = if v.filter.priority.is_empty() {
                "Toutes priorités".to_owned()
            } else {
                format!("Priorité {} et plus", v.filter.priority)
            };
            egui::ComboBox::from_id_salt("prio").selected_text(prio_text).show_ui(ui, |ui| {
                immediate |= ui.selectable_value(&mut v.filter.priority, String::new(), "Toutes priorités").changed();
                for l in ["urgent", "haute", "moyenne"] {
                    immediate |=
                        ui.selectable_value(&mut v.filter.priority, l.to_string(), format!("{l} et plus")).changed();
                }
            });
            immediate |= ui.checkbox(&mut v.filter.kev_only, "Exploitée (KEV)").changed();
            immediate |= ui
                .checkbox(&mut v.filter.dismissed, "Écartées")
                .on_hover_text("Faux positifs, risques acceptés et reports en cours, décidés dans le dashboard.")
                .changed();
            immediate |= ui.checkbox(&mut v.filter.fixable_only, "Correctif disponible").changed();
            if (!v.filter.query.is_empty()
                || !v.filter.severity.is_empty()
                || !v.filter.target.is_empty()
                || v.filter.fixable_only
                || v.filter.kev_only
                || v.filter.dismissed
                || !v.filter.priority.is_empty())
                && ui.small_button("Effacer les filtres").clicked()
            {
                let limit = v.filter.limit;
                v.filter = argonis_client::model::FindingFilter { limit, ..Default::default() };
                immediate = true;
            }
        });
        if changed {
            v.filter_dirty = Some(std::time::Instant::now());
        }
    }
    if immediate {
        app.load_findings(id);
    }
    ui.add_space(6.0);

    let v = app.view(id);
    if !v.findings_loaded {
        ui.spinner();
        return;
    }
    if v.findings.is_empty() {
        ui.add_space(30.0);
        ui.vertical_centered(|ui| ui.label(muted("Aucune faille pour ces filtres.")));
        return;
    }
    let selected = v.vuln.as_ref().map(|x| x.id.clone());
    let rows: Vec<Finding> = v.findings.clone();
    let mut open = None;
    let n = rows.len();
    // Défilement horizontal quand le panneau de détail réduit la place.
    egui::ScrollArea::horizontal()
        .auto_shrink([false, false])
        .show(ui, |ui| findings_table(ui, &rows, selected.as_deref(), &mut open, n));
    if let Some(vid) = open {
        app.open_vuln(id, &vid);
    }
}

fn findings_table(ui: &mut egui::Ui, rows: &[Finding], selected: Option<&str>, open: &mut Option<String>, n: usize) {
    TableBuilder::new(ui)
        .id_salt("findings")
        .striped(true)
        .sense(Sense::click())
        .auto_shrink([false, false])
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::exact(96.0))
        .column(Column::exact(84.0))
        .column(Column::exact(44.0))
        .column(Column::initial(150.0).at_least(110.0).resizable(true))
        .column(Column::remainder().at_least(200.0).clip(true))
        .column(Column::initial(170.0).at_least(110.0).resizable(true).clip(true))
        .column(Column::initial(120.0).at_least(80.0).resizable(true).clip(true))
        .column(Column::initial(140.0).at_least(90.0).resizable(true).clip(true))
        .column(Column::exact(70.0))
        .header(22.0, |mut h| {
            for t in ["Priorité", "Sévérité", "Score", "Faille", "Résumé", "Paquet", "Corrigé en", "Application", "Vue"]
            {
                h.col(|ui| {
                    ui.label(muted(t).size(12.0));
                });
            }
        })
        .body(|body| {
            body.rows(40.0, n, |mut row| {
                let f = &rows[row.index()];
                row.set_selected(selected == Some(f.vuln_id.as_str()));
                row.col(|ui| priority_cell(ui, f));
                row.col(|ui| theme::badge(ui, &f.severity));
                row.col(|ui| {
                    ui.label(if f.score > 0.0 { format!("{:.1}", f.score) } else { "–".into() });
                });
                row.col(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&f.vuln_id).monospace().size(12.0));
                        if let Some(c) = f.cves.first() {
                            ui.label(muted(c).size(11.0));
                        }
                    });
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(&f.summary).truncate());
                });
                row.col(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&f.package).strong());
                        ui.label(muted(format!("{} · {}", f.version, f.ecosystem)).size(11.0));
                    });
                });
                row.col(|ui| {
                    if f.fixed.is_empty() {
                        ui.label(muted("aucun correctif"));
                    } else {
                        ui.label(RichText::new(&f.fixed).color(theme::OK).monospace().size(12.0));
                    }
                });
                row.col(|ui| {
                    ui.vertical(|ui| {
                        ui.label(if f.coolify_name.is_empty() { &f.target_name } else { &f.coolify_name });
                        ui.label(muted(&f.node).size(11.0));
                    });
                });
                row.col(|ui| {
                    ui.label(muted(time::ago(&f.first_seen)).size(12.0));
                });
                if row.response().clicked() {
                    *open = Some(f.vuln_id.clone());
                }
            });
        });
}

fn vuln_panel(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let v = app.view(id);
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
            if ui.small_button("Fermer").clicked() {
                v.vuln = None;
                v.vuln_loading = false;
            }
            if v.vuln_loading {
                ui.spinner();
            }
        });
    });
    let Some(x) = v.vuln.clone() else { return };
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| vuln_detail(ui, &x));
}

fn vuln_detail(ui: &mut egui::Ui, x: &Vuln) {
    ui.horizontal(|ui| {
        theme::badge(ui, &x.severity);
        if x.score > 0.0 {
            ui.label(RichText::new(format!("CVSS {:.1}", x.score)).strong());
        }
    });
    ui.add_space(4.0);
    ui.label(RichText::new(&x.id).size(18.0).monospace().strong());
    if !x.cves.is_empty() {
        ui.label(muted(x.cves.join(", ")));
    }
    ui.add_space(6.0);
    ui.label(RichText::new(&x.summary).size(15.0).strong());
    ui.label(
        muted(format!("publiée le {}  ·  modifiée le {}", time::date(&x.published), time::date(&x.modified)))
            .size(12.0),
    );

    ui.add_space(12.0);
    theme::heading(ui, "Concerné");
    ui.add_space(4.0);
    for f in &x.findings {
        theme::card().inner_margin(10).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(if f.coolify_name.is_empty() { &f.target_name } else { &f.coolify_name }).strong(),
                );
                ui.label(muted(format!("sur {}", f.node)));
                if !f.priority_level.is_empty() {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| priority_cell(ui, f));
                }
            });
            ui.label(RichText::new(format!("{} {}  ({})", f.package, f.version, f.ecosystem)).monospace().size(12.0));
            let status = argonis_client::model::status_label(&f.status);
            if !status.is_empty() {
                let mut t = format!("Suivi : {status}");
                if !f.postponed_until.is_empty() {
                    t.push_str(&format!(" jusqu'au {}", time::date(&f.postponed_until)));
                }
                ui.label(RichText::new(t).color(theme::ACCENT).size(12.0));
                if !f.status_note.is_empty() {
                    ui.label(muted(format!("« {} »", f.status_note)).size(12.0));
                }
            }
            if f.criticality == "critique" {
                ui.label(RichText::new("Cible déclarée critique").color(theme::WARN).size(12.0));
            }
            if f.fixed.is_empty() {
                ui.label(RichText::new("Pas encore de version corrigée").color(theme::WARN).size(12.0));
            } else {
                ui.label(RichText::new(format!("Mettre à jour vers {}", f.fixed)).color(theme::OK).size(12.0));
            }
        });
        ui.add_space(4.0);
    }

    if !x.details.is_empty() {
        ui.add_space(12.0);
        theme::heading(ui, "Détails");
        ui.label(muted("Texte de l'avis publié, affiché tel quel (source externe).").size(11.0));
        ui.add_space(4.0);
        // Texte externe non fiable : affiché comme texte brut, jamais interprété.
        ui.add(egui::Label::new(x.details.as_str()).wrap());
    }

    if !x.references.is_empty() {
        ui.add_space(12.0);
        theme::heading(ui, "Références");
        for r in &x.references {
            // Seuls les liens https sont cliquables.
            if r.starts_with("https://") {
                ui.hyperlink_to(RichText::new(r).size(12.0), r);
            } else {
                ui.label(muted(r).size(12.0));
            }
        }
    }
}

/// Priorité d'un constat : score, niveau et marqueurs (exploitée, exposée).
fn priority_cell(ui: &mut egui::Ui, f: &Finding) {
    if f.priority_level.is_empty() {
        ui.label(muted("–")); // serveur antérieur à la priorisation
        return;
    }
    let c = theme::priority(&f.priority_level);
    ui.vertical(|ui| {
        ui.label(RichText::new(format!("{}  {}", f.priority, f.priority_level)).color(c).strong().size(12.0));
        let mut tags = Vec::new();
        if f.kev {
            tags.push(if f.ransomware { "KEV · rançongiciel" } else { "KEV" });
        }
        if f.exposed {
            tags.push("exposé");
        }
        let status = argonis_client::model::status_label(&f.status);
        if !status.is_empty() {
            let r = ui.label(RichText::new(status).color(theme::ACCENT).size(11.0));
            if !f.status_note.is_empty() {
                r.on_hover_text(&f.status_note);
            }
        } else if !tags.is_empty() {
            ui.label(RichText::new(tags.join(" · ")).color(theme::DANGER).size(11.0));
        } else if f.epss > 0.0 {
            ui.label(muted(format!("EPSS {:.0} %", f.epss * 100.0)).size(11.0));
        }
    });
}
