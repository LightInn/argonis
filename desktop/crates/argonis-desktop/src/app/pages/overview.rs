//! La vue d'ensemble d'un serveur : compteurs par gravité, urgences, machines, applications.

use argonis_client::model::{FindingFilter, SEVERITIES, Summary, Target};
use eframe::egui::{self, Sense, Vec2};

use super::server;
use crate::app::App;
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::theme;
use crate::ui::widgets::{self as w, ButtonKind, Col};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(id) = server::gate(app, ui) else { return };
    let Some(profile) = app.profile(&id).cloned() else { return };
    let Some(s) = app.view(&id).summary.clone() else { return };
    let (busy, error) = {
        let v = app.view(&id);
        (v.loading > 0 || v.connecting, v.error.clone())
    };
    let mut go: Option<FindingFilter> = None;
    let mut retry = false;
    let mut refresh = false;

    w::page(ui, |ui| {
        let mut block = 0;
        let mut next = || {
            block += 1;
            block - 1
        };
        w::enter_block(ui, next(), |ui| {
            let sub = format!("{}  ·  mis à jour {}", profile.url, time::ago(&s.generated_at));
            w::page_header(ui, "Vue d'ensemble", profile.label(), &sub, |ui| {
                if w::button_ex(ui, Some(Icon::Refresh), "Actualiser", ButtonKind::Secondary, !busy).clicked() {
                    refresh = true;
                }
            });
            if let Some(e) = &error {
                retry = w::error_banner(ui, e, Some("Réessayer"));
                ui.add_space(theme::S2);
            }
        });

        w::enter_block(ui, next(), |ui| {
            // Un compteur par gravité, plus les failles corrigeables : un clic ouvre la liste filtrée
            let tiles: Vec<(String, u32, egui::Color32, &str, FindingFilter)> = SEVERITIES
                .iter()
                .map(|sev| {
                    (
                        theme::severity_plural(sev).to_string(),
                        s.counts.get(sev),
                        theme::severity(sev),
                        "failles",
                        FindingFilter { severity: sev.to_string(), ..Default::default() },
                    )
                })
                .chain([(
                    "Corrigeables".to_string(),
                    s.counts.fixable,
                    theme::GREEN,
                    "avec un correctif",
                    FindingFilter { fixable_only: true, ..Default::default() },
                )])
                .collect();
            w::grid(ui, 148.0, 6, theme::GAP, tiles.len(), |ui, i, _| {
                let (label, n, color, hint, filter) = &tiles[i];
                if w::stat_tile(ui, ("sev", i), label, *n, *color, hint).clicked() {
                    go = Some(filter.clone());
                }
            });
        });

        if s.urgent > 0 || s.exploited > 0 {
            w::enter_block(ui, next(), |ui| {
                ui.add_space(theme::S2);
                let (resp, ()) = w::click_card(ui, "urgent", false, Some(theme::ROSE), |ui| {
                    ui.horizontal(|ui| {
                        w::icon_square(ui, Icon::Warning, 18.0, theme::ROSE);
                        ui.label(theme::T_BASE.rich(format!("{} à traiter en urgence", s.urgent), theme::ROSE));
                        ui.label(theme::T_SM.rich(
                            format!("·  {} exploitées activement (catalogue KEV de la CISA)", s.exploited),
                            theme::SUB,
                        ));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(theme::T_XS.rich("Voir la liste", theme::SUB2));
                        });
                    });
                });
                if resp.clicked() {
                    go = Some(FindingFilter { priority: "urgent".into(), ..Default::default() });
                }
            });
        }
        if s.dismissed > 0 {
            ui.add_space(theme::S1);
            let text = format!(
                "{} constat(s) écarté(s) dans le dashboard (faux positifs, risques acceptés, reports) ne sont pas comptés.",
                s.dismissed
            );
            let r = ui
                .add(egui::Label::new(theme::T_XS.rich(text, theme::SUB)).sense(Sense::click()))
                .on_hover_text("Voir les constats écartés");
            w::hand(ui, &r);
            if r.clicked() {
                go = Some(FindingFilter { dismissed: true, ..Default::default() });
            }
        }

        w::enter_block(ui, next(), |ui| {
            ui.add_space(theme::S4);
            w::section_title(
                ui,
                "Machines",
                &match &s.last_scan {
                    Some(ls) => format!(
                        "dernière analyse {}{}",
                        time::ago(&ls.finished_at),
                        if ls.status.is_empty() || ls.status == "ok" { "" } else { " (en échec)" }
                    ),
                    None => String::new(),
                },
            );
            ui.add_space(theme::S2);
            nodes(ui, &s);
        });

        w::enter_block(ui, next(), |ui| {
            ui.add_space(theme::S4);
            w::section_title(ui, "Applications et hôtes", "cliquez une ligne pour voir ses failles");
            ui.add_space(theme::S2);
            if let Some(t) = targets(ui, &s) {
                go = Some(FindingFilter { target: t, ..Default::default() });
            }
        });
    });

    if refresh {
        app.refresh(&id);
    }
    if retry {
        let v = app.view(&id);
        v.error = None;
        app.connect(&id);
    }
    if let Some(f) = go {
        app.show_findings(&id, f);
    }
}

fn role_label(role: &str) -> &str {
    match role {
        "primary" => "principal",
        "secondary" => "secondaire",
        other => other,
    }
}

fn nodes(ui: &mut egui::Ui, s: &Summary) {
    if s.nodes.is_empty() {
        w::card(ui, |ui| {
            ui.label(theme::T_SM.rich("Aucune machine n'a encore envoyé d'inventaire.", theme::SUB));
        });
        return;
    }
    let cols = [
        Col { key: 0, title: "Machine", min: 160.0, grow: 1.0, ..Default::default() },
        Col { key: 1, title: "Rôle", min: 96.0, priority: 2, ..Default::default() },
        Col { key: 2, title: "Dernier envoi", min: 120.0, priority: 0, ..Default::default() },
        Col { key: 3, title: "Cibles", min: 56.0, align: egui::Align::Max, priority: 1, ..Default::default() },
        Col { key: 4, title: "Version", min: 96.0, priority: 3, ..Default::default() },
    ];
    w::table_frame(ui, |ui| {
        let xs = w::table_layout(ui.cursor().left(), ui.available_width(), &cols);
        w::table_head(ui, "nodes", &cols, &xs, (u8::MAX, false));
        for n in &s.nodes {
            let rect = w::table_row_static(ui, 44.0);
            if !ui.is_rect_visible(rect) {
                continue;
            }
            let y = rect.center().y;
            let (Some(x0), Some(x2)) = (xs[0], xs[2]) else { continue };
            let (x1, x3, x4) = (xs[1], xs[3], xs[4]);
            let dot = if n.revoked {
                theme::ROSE
            } else if n.silent {
                theme::GOLD
            } else {
                theme::GREEN
            };
            ui.painter().circle_filled(egui::pos2(x0.min + 4.0, y), 4.0, dot);
            w::cell_text(
                ui,
                egui::Rangef::new(x0.min + 16.0, x0.max),
                y,
                egui::Align::Min,
                &n.name,
                theme::T_SM.strong(),
                theme::TEXT,
            );
            if let Some(x) = x1 {
                w::cell_text(ui, x, y, egui::Align::Min, role_label(&n.role), theme::T_SM, theme::SUB2);
            }
            let (seen_color, seen) = (if n.silent { theme::GOLD } else { theme::SUB2 }, time::ago(&n.last_seen));
            w::cell_text(ui, x2, y, egui::Align::Min, &seen, theme::T_SM, seen_color);
            if let Some(x) = x3 {
                w::cell_text(ui, x, y, egui::Align::Max, &n.targets.to_string(), theme::F_SM, theme::TEXT);
            }
            if let Some(x) = x4 {
                w::cell_text(ui, x, y, egui::Align::Min, &n.version, theme::T_XS, theme::SUB);
            }
            if n.silent {
                ui.interact(rect, ui.scope_id().with(("node", &n.name)), Sense::hover())
                    .on_hover_text("Cette machine ne donne plus de nouvelles.");
            }
        }
    });
}

/// Tableau des cibles ; renvoie l'identifiant de la cible cliquée.
fn targets(ui: &mut egui::Ui, s: &Summary) -> Option<String> {
    if s.targets.is_empty() {
        w::card(ui, |ui| {
            ui.label(theme::T_SM.rich(
                "Rien d'inventorié pour l'instant : la première analyse n'est peut-être pas terminée.",
                theme::SUB,
            ));
        });
        return None;
    }
    let mut rows: Vec<&Target> = s.targets.iter().collect();
    rows.sort_by(|a, b| {
        (b.counts.critical, b.counts.high, b.counts.total())
            .cmp(&(a.counts.critical, a.counts.high, a.counts.total()))
            .then(a.name.cmp(&b.name))
    });
    let mut cols = vec![
        Col { key: 0, title: "Application", min: 190.0, grow: 1.0, ..Default::default() },
        Col { key: 1, title: "Projet", min: 100.0, priority: 2, ..Default::default() },
        Col { key: 2, title: "Machine", min: 90.0, priority: 1, ..Default::default() },
        Col { key: 3, title: "Paquets", min: 60.0, align: egui::Align::Max, priority: 3, ..Default::default() },
    ];
    let sev_titles = ["C", "É", "M", "F", "?"];
    for (i, t) in sev_titles.iter().enumerate() {
        cols.push(Col {
            key: 10 + i as u8,
            title: t,
            hint: theme::severity_plural(SEVERITIES[i]),
            min: 34.0,
            align: egui::Align::Max,
            priority: if i == 4 { 1 } else { 0 },
            ..Default::default()
        });
    }
    let mut clicked = None;
    w::table_frame(ui, |ui| {
        let xs = w::table_layout(ui.cursor().left(), ui.available_width(), &cols);
        w::table_head(ui, "targets", &cols, &xs, (u8::MAX, false));
        for t in rows {
            let (rect, resp) = w::table_row(ui, &t.id, theme::TABLE_ROW_H, false);
            if ui.is_rect_visible(rect) {
                let y = rect.center().y;
                if let Some(x) = xs[0] {
                    let mut sub = if t.kind == "host" { "hôte".to_owned() } else { t.image.clone() };
                    if !t.public_ports.is_empty() {
                        sub.push_str(&format!("  ·  exposé : {}", t.public_ports.join(", ")));
                    }
                    w::cell_two_lines(ui, x, y, t.display_name(), theme::T_SM.strong(), theme::TEXT, &sub);
                }
                if let Some(x) = xs[1] {
                    w::cell_text(ui, x, y, egui::Align::Min, t.project(), theme::T_SM, theme::SUB2);
                }
                if let Some(x) = xs[2] {
                    w::cell_text(ui, x, y, egui::Align::Min, &t.node, theme::T_SM, theme::SUB2);
                }
                if let Some(x) = xs[3] {
                    w::cell_text(ui, x, y, egui::Align::Max, &t.packages.to_string(), theme::F_SM, theme::SUB);
                }
                for (i, sev) in SEVERITIES.iter().enumerate() {
                    let Some(x) = xs[4 + i] else { continue };
                    let n = t.counts.get(sev);
                    let c = if n == 0 { theme::MUTED } else { theme::severity(sev) };
                    w::cell_text(ui, x, y, egui::Align::Max, &n.to_string(), theme::F_SM, c);
                }
            }
            if resp.clicked() {
                clicked = Some(t.id.clone());
            }
        }
    });
    let _ = Vec2::ZERO;
    clicked
}
