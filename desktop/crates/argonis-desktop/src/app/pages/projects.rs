//! Tous les projets : un projet est un cluster Argonis appairé (un principal). Chaque carte
//! montre l'état d'un projet sans l'ouvrir ; un clic l'ouvre, et on peut le renommer.

use argonis_client::Profile;
use argonis_client::model::{DeviceStatus, Summary};
use eframe::egui;

use crate::app::{App, Page};
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{atlas, theme};

enum Act {
    Open(String),
    Rename(String, String),
    StartRename(String, String),
    CancelRename,
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let projects: Vec<(Profile, Option<Summary>, Option<String>, bool)> = app
        .profiles
        .clone()
        .into_iter()
        .map(|p| {
            let v = app.view(&p.device_id);
            (p.clone(), v.summary.clone(), v.error.clone(), v.connecting || v.loading > 0)
        })
        .collect();
    let renaming = app.renaming.clone();
    let mut act: Option<Act> = None;
    let mut buffer = renaming.as_ref().map(|(_, b)| b.clone());
    let mut add = false;

    w::page(ui, |ui| {
        let sub = match projects.len() {
            0 => "Aucun projet".to_owned(),
            1 => "1 projet".to_owned(),
            n => format!("{n} projets"),
        };
        w::page_header(ui, "Projets", "Tous vos clusters", &sub, |ui| {
            if w::button_ex(ui, Some(Icon::Plus), "Ajouter un projet", ButtonKind::Primary, true).clicked() {
                add = true;
            }
        });
        if projects.is_empty() {
            w::empty_state(
                ui,
                Icon::Server,
                "Aucun projet",
                "Un projet est un cluster Argonis (un principal). Appairez-en autant que vous voulez.",
            );
            return;
        }

        // Les projets qui demandent de l'attention en premier : urgences, puis critiques.
        let mut order: Vec<usize> = (0..projects.len()).collect();
        order.sort_by_key(|&i| {
            let (_, s, _, _) = &projects[i];
            std::cmp::Reverse(s.as_ref().map_or((0, 0), |s| (s.urgent, s.counts.critical)))
        });

        // L'archipel : une île par projet, une case par cible, de la couleur de sa pire faille
        let islands: Vec<atlas::Island> = order
            .iter()
            .map(|&i| {
                let (p, s, _, _) = &projects[i];
                let mut tiles: Vec<atlas::Tile> = s
                    .as_ref()
                    .map(|s| {
                        s.targets
                            .iter()
                            .map(|t| atlas::Tile {
                                fill: argonis_client::model::SEVERITIES[..4]
                                    .iter()
                                    .find(|sev| t.counts.get(sev) > 0)
                                    .map_or(theme::MAP_RANG, |sev| theme::map_cell(sev)),
                                tip: format!("{}  ·  {} faille(s)", t.display_name(), t.counts.total()),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if tiles.is_empty() {
                    tiles.push(atlas::Tile { fill: theme::STONE, tip: "Pas encore d'inventaire".into() });
                }
                atlas::Island { title: p.label().to_owned(), tiles }
            })
            .collect();
        w::card(ui, |ui| {
            ui.label(theme::T_CARD_HEAD.rich("Archipel", theme::TEXT));
            ui.label(theme::T_XS.rich("une île par projet, une case par cible ; un clic ouvre le projet", theme::SUB));
            ui.add_space(theme::S3);
            if let Some((i, _)) = atlas::island_map(ui, &islands, None) {
                act = Some(Act::Open(projects[order[i]].0.device_id.clone()));
            }
        });
        ui.add_space(theme::GAP);

        w::grid(ui, 360.0, 3, theme::GAP, order.len(), |ui, n, _| {
            let (p, summary, error, busy) = &projects[order[n]];
            let is_renaming = renaming.as_ref().is_some_and(|(id, _)| *id == p.device_id);
            let (resp, ()) = w::click_card(ui, ("project", &p.device_id), false, None, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    let (color, label) = match p.status {
                        DeviceStatus::Approved if error.is_some() => (theme::ROSE, "injoignable"),
                        DeviceStatus::Approved => (theme::GREEN, "connecté"),
                        DeviceStatus::Pending => (theme::GOLD, "en attente"),
                        DeviceStatus::Rejected => (theme::ROSE, "refusé"),
                        DeviceStatus::Revoked => (theme::ROSE, "révoqué"),
                    };
                    w::dot(ui, color);
                    if is_renaming {
                        if let Some(b) = buffer.as_mut() {
                            let r = w::text_field(ui, b, "Nom du projet", 190.0);
                            r.request_focus();
                            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                act = Some(Act::Rename(p.device_id.clone(), b.clone()));
                            }
                            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                act = Some(Act::CancelRename);
                            }
                        }
                        if w::icon_button(ui, Icon::Check, "Enregistrer").clicked()
                            && let Some(b) = buffer.as_ref()
                        {
                            act = Some(Act::Rename(p.device_id.clone(), b.clone()));
                        }
                    } else {
                        ui.label(theme::T_BASE.strong().rich(p.label(), theme::TEXT));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(theme::T_XS.rich(label, theme::SUB));
                        });
                    }
                });
                ui.label(theme::T_XS.rich(&p.url, theme::SUB2));
                if let Some(s) = summary {
                    ui.add_space(theme::S1);
                    ui.horizontal(|ui| {
                        counter(ui, s.counts.critical, "critiques", theme::severity("CRITICAL"));
                        counter(ui, s.counts.high, "hautes", theme::severity("HIGH"));
                        counter(ui, s.counts.medium, "moyennes", theme::severity("MEDIUM"));
                    });
                    if s.urgent > 0 || s.exploited > 0 {
                        ui.horizontal(|ui| {
                            w::dot(ui, theme::ROSE);
                            ui.label(theme::T_SM.rich(
                                format!("{} à traiter en urgence · {} exploitées", s.urgent, s.exploited),
                                theme::TEXT,
                            ));
                        });
                    } else {
                        ui.horizontal(|ui| {
                            w::dot(ui, theme::GREEN);
                            ui.label(theme::T_SM.rich("Rien d'urgent", theme::SUB2));
                        });
                    }
                    let scan = match &s.last_scan {
                        Some(ls) => format!("dernière analyse {}", time::ago(&ls.finished_at)),
                        None => "pas encore analysé".to_owned(),
                    };
                    ui.label(theme::T_XS.rich(
                        format!("{} machine(s) · {} cible(s) · {scan}", s.nodes.len(), s.targets.len()),
                        theme::SUB,
                    ));
                } else if let Some(e) = error {
                    ui.label(theme::T_XS.rich(e, theme::ROSE));
                } else if *busy || p.status == DeviceStatus::Approved {
                    ui.label(theme::T_XS.rich("Chargement…", theme::SUB));
                } else {
                    ui.label(
                        theme::T_XS.rich("Confirmez ce poste dans le dashboard pour voir ses failles.", theme::SUB),
                    );
                }
                if !is_renaming {
                    ui.add_space(theme::S1);
                    ui.horizontal(|ui| {
                        if w::button(ui, "Renommer", ButtonKind::Ghost).clicked() {
                            act = Some(Act::StartRename(p.device_id.clone(), p.label().to_owned()));
                        }
                    });
                }
            });
            if resp.clicked() && !is_renaming && act.is_none() {
                act = Some(Act::Open(p.device_id.clone()));
            }
        });
    });

    if let (Some((id, _)), Some(b)) = (&app.renaming, buffer)
        && !matches!(act, Some(Act::Rename(..) | Act::CancelRename | Act::StartRename(..)))
    {
        app.renaming = Some((id.clone(), b));
    }
    if add {
        app.go(Page::Pair);
    }
    match act {
        Some(Act::Open(id)) => {
            app.select(&id);
            app.go(Page::Overview);
        }
        Some(Act::StartRename(id, text)) => app.renaming = Some((id, text)),
        Some(Act::Rename(id, text)) => {
            app.rename_project(&id, &text);
            app.renaming = None;
        }
        Some(Act::CancelRename) => app.renaming = None,
        None => {}
    }
}

fn counter(ui: &mut egui::Ui, n: u32, label: &str, color: egui::Color32) {
    let c = if n == 0 { theme::MUTED } else { color };
    ui.label(theme::F_MD.rich(n.to_string(), if n == 0 { theme::MUTED } else { theme::TEXT }));
    let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
    ui.painter().rect_filled(r, 0.0, c);
    ui.label(theme::T_XS.rich(label, theme::SUB));
    ui.add_space(theme::S2);
}
