//! La vue d'ensemble d'un serveur : ce qu'il y a à faire, pas la liste des failles.
//!
//! Comme le dashboard (`internal/web/templates/index.html`), elle montre le plan d'action du
//! serveur (`GET /api/v1/actions`) : chaque faille corrigeable est rangée sous le geste qui la
//! corrige (mettre à jour l'hôte, une image, une dépendance…), les urgentes d'abord. Ce qui n'a
//! pas encore de correctif est compté « en attente » et n'appelle rien. Le bruit (code jamais
//! exécuté, outil de build) est écarté, avec un lien pour le voir.
//!
//! En haut : la carte (une île par projet, une case par cible, de la couleur de ce qu'il y a à y
//! faire) et une phrase qui résume ; puis les actions « Maintenant », puis les autres par projet.

use crate::common::num;
use std::collections::HashMap;

use argonis_client::model::{Action, FindingFilter, Plan, Summary, Target};
use eframe::egui::{self, Color32, Sense, Vec2};

use super::server;
use crate::app::App;
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{atlas, landscape, theme};

/// Où mène un clic de la vue d'ensemble
enum Go {
    Findings(FindingFilter),
    Vuln(String),
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(id) = server::gate(app, ui) else { return };
    let Some(profile) = app.profile(&id).cloned() else { return };
    let Some(s) = app.view(&id).summary.clone() else { return };
    let (busy, error, plan, unsupported) = {
        let v = app.view(&id);
        (v.loading > 0 || v.connecting, v.error.clone(), v.plan.clone(), v.plan_unsupported)
    };
    let show_band = app.settings.landscape && !app.settings.sober;
    let sober = app.settings.sober;
    let mut go: Option<Go> = None;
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
            // Une machine muette : son inventaire vieillit, c'est la seule chose à dire sur les machines
            for n in s.nodes.iter().filter(|n| n.silent && !n.revoked) {
                w::card_with(ui, theme::PANEL, theme::BORDER, theme::S3, |ui| {
                    ui.horizontal(|ui| {
                        w::dot(ui, theme::WARNING);
                        ui.label(theme::T_SM.rich(
                            format!(
                                "La machine {} n'a rien envoyé depuis {} : son inventaire n'est plus à jour.",
                                n.name,
                                time::ago(&n.last_seen)
                            ),
                            theme::SUB2,
                        ));
                    });
                });
                ui.add_space(theme::S2);
            }
        });

        if unsupported {
            w::enter_block(ui, next(), |ui| {
                if let Some(g) = old_server(ui, &s) {
                    go = Some(g);
                }
            });
        } else if let Some(plan) = &plan {
            if show_band {
                w::enter_block(ui, next(), |ui| band(ui, &s));
            }
            // La carte des cibles redit le plan : le mode sobre n'en garde que la phrase
            w::enter_block(ui, next(), |ui| {
                let g = if sober { plan_text(ui, plan) } else { atlas_card(ui, &s, plan) };
                if g.is_some() {
                    go = g;
                }
            });
            let (now, rest): (Vec<&Action>, Vec<&Action>) = plan.actions.iter().partition(|a| a.urgent);
            if !now.is_empty() {
                w::enter_block(ui, next(), |ui| {
                    ui.add_space(theme::S5);
                    let note = format!("{} {}", now.len(), plural(now.len(), "action urgente", "actions urgentes"));
                    w::section_title(ui, "Maintenant", &note);
                    ui.add_space(theme::S2);
                    for (i, a) in now.iter().enumerate() {
                        if let Some(g) = action_card(ui, ("now", i), a) {
                            go = Some(g);
                        }
                        ui.add_space(theme::GAP);
                    }
                });
            }
            for (gi, (project, acts)) in group(&rest).into_iter().enumerate() {
                w::enter_block(ui, next(), |ui| {
                    ui.add_space(theme::S4);
                    let fixes: u32 = acts.iter().map(|a| a.fixes).sum();
                    let note = format!(
                        "{} {}  ·  {} {}",
                        acts.len(),
                        plural(acts.len(), "action", "actions"),
                        fixes,
                        plural(fixes as usize, "faille corrigée", "failles corrigées")
                    );
                    w::section_title(ui, &project, &note);
                    ui.add_space(theme::S2);
                    for (i, a) in acts.iter().enumerate() {
                        if let Some(g) = action_card(ui, (gi, i), a) {
                            go = Some(g);
                        }
                        ui.add_space(theme::GAP);
                    }
                });
            }
            w::enter_block(ui, next(), |ui| {
                ui.add_space(theme::S4);
                if let Some(g) = foot(ui, &s) {
                    go = Some(g);
                }
            });
        } else {
            w::enter_block(ui, next(), |ui| {
                w::card(ui, |ui| {
                    ui.label(theme::T_SM.rich("Calcul du plan d'action…", theme::SUB));
                });
            });
        }
    });

    if refresh {
        app.refresh(&id);
    }
    if retry {
        let v = app.view(&id);
        v.error = None;
        app.connect(&id);
    }
    match go {
        Some(Go::Findings(f)) => app.show_findings(&id, f),
        Some(Go::Vuln(vid)) => {
            app.show_findings(&id, FindingFilter { query: vid.clone(), ..Default::default() });
            app.open_vuln(&id, &vid);
        }
        None => {}
    }
}

const fn plural<'a>(n: usize, one: &'a str, many: &'a str) -> &'a str {
    if n > 1 { many } else { one }
}

/// Le bandeau du pré : une lanterne par faille critique ouverte, des lucioles pendant une
/// collecte, la brume quand une machine se tait (docs/design/atlas.md, grammaire du pré).
fn band(ui: &mut egui::Ui, s: &Summary) {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 132.0), Sense::hover());
    let running = s.last_scan.as_ref().is_some_and(|l| l.status == "running");
    let fog = s
        .nodes
        .iter()
        .filter(|n| n.silent && !n.revoked)
        .map(|n| time::days_since(&n.last_seen).max(1))
        .max()
        .unwrap_or(0);
    let sc = landscape::Scene::now(s.counts.critical, running, fog);
    landscape::paint(ui, rect, &sc);
    ui.painter().rect_stroke(rect, theme::r(theme::R_LG), w::stroke(theme::BORDER), egui::StrokeKind::Inside);
    resp.on_hover_text(landscape::says(&sc));
    ui.add_space(theme::S4);
}

/// Ce qu'une case de la carte dit : ce qu'il y a à faire sur la cible.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum State {
    Nothing,
    Planned,
    Important,
    Now,
}

impl State {
    const fn of(a: &Action) -> Self {
        if a.urgent {
            Self::Now
        } else if a.priority >= 50 {
            Self::Important
        } else {
            Self::Planned
        }
    }

    const fn color(self) -> Color32 {
        match self {
            // la rampe éteinte des cases : le rouge critique reste la seule couleur vive
            Self::Now => theme::MAP_CRIT,
            Self::Important => theme::MAP_HAUTE,
            Self::Planned => theme::MAP_MOY,
            Self::Nothing => theme::MAP_RANG,
        }
    }

    /// La couleur vive d'un état, hors de la carte (jauges, titres)
    const fn ink(self) -> Color32 {
        match self {
            Self::Now => theme::ROSE,
            Self::Important => theme::ORANGE,
            Self::Planned => theme::GOLD,
            Self::Nothing => theme::SUB,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Now => "maintenant",
            Self::Important => "important",
            Self::Planned => "à prévoir",
            Self::Nothing => "rien à faire",
        }
    }
}

/// L'île d'une cible : son projet, sinon sa machine
fn island_of(t: &Target) -> String {
    let p = t.project();
    if p.is_empty() { t.node.clone() } else { p.to_owned() }
}

/// La carte et le résumé du plan ; un clic sur une case ouvre ses failles.
fn atlas_card(ui: &mut egui::Ui, s: &Summary, plan: &Plan) -> Option<Go> {
    let mut state: HashMap<&str, State> = HashMap::new();
    for a in &plan.actions {
        for t in &a.targets {
            let e = state.entry(t.id.as_str()).or_insert(State::Nothing);
            *e = (*e).max(State::of(a));
        }
    }
    let mut names: Vec<String> = Vec::new();
    let mut by: Vec<Vec<&Target>> = Vec::new();
    for t in &s.targets {
        let n = island_of(t);
        if let Some(i) = names.iter().position(|x| *x == n) {
            by[i].push(t);
        } else {
            names.push(n);
            by.push(vec![t]);
        }
    }
    let st = |t: &Target| state.get(t.id.as_str()).copied().unwrap_or(State::Nothing);
    for ts in &mut by {
        ts.sort_by_key(|t| (std::cmp::Reverse(st(t)), t.display_name().to_owned()));
    }
    let islands: Vec<atlas::Island> = names
        .iter()
        .zip(&by)
        .map(|(n, ts)| atlas::Island {
            title: n.clone(),
            tiles: ts
                .iter()
                .map(|t| atlas::Tile {
                    fill: st(t).color(),
                    tip: format!("{}  ·  {}", t.display_name(), st(t).label()),
                })
                .collect(),
        })
        .collect();
    let mut go_map = None;
    let mut go_text = None;
    w::columns2(
        ui,
        860.0,
        theme::GAP,
        0.56,
        |ui| {
            w::card(ui, |ui| {
                if !islands.is_empty()
                    && let Some((i, t)) = atlas::island_map(ui, &islands, None)
                {
                    go_map = Some(Go::Findings(FindingFilter { target: by[i][t].id.clone(), ..Default::default() }));
                }
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::S4;
                    for s in [State::Now, State::Important, State::Planned, State::Nothing] {
                        w::dot_label(ui, s.color(), s.label(), theme::T_XS, theme::SUB);
                    }
                });
            });
        },
        |ui| {
            go_text = plan_text(ui, plan);
        },
    );
    go_map.or(go_text)
}

/// La phrase du plan : combien d'actions, combien d'urgentes, ce qui attend l'éditeur
fn plan_text(ui: &mut egui::Ui, plan: &Plan) -> Option<Go> {
    let mut go = None;
    w::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = theme::S2;
        let n = plan.actions.len();
        if n == 0 {
            ui.label(theme::F_LG.rich("Rien à faire.", theme::TEXT));
            ui.label(theme::T_BASE.rich("Aucune faille à traiter n'a de correctif publié.", theme::SUB2));
        } else {
            ui.label(theme::F_LG.rich(
                format!(
                    "{n} {} {} des {} failles à traiter.",
                    plural(n, "action corrige", "actions corrigent"),
                    plan.fixable,
                    plan.open
                ),
                theme::TEXT,
            ));
            let (text, color) = match plan.urgent {
                0 => ("Rien d'urgent.".to_owned(), theme::SUB2),
                u => (format!("{u} {}.", plural(u as usize, "est urgente", "sont urgentes")), theme::ROSE),
            };
            ui.label(theme::T_BASE.rich(text, color));
        }
        if plan.waiting > 0 {
            ui.add_space(theme::S2);
            let mut t = format!(
                "{} {} un correctif de l'éditeur",
                plan.waiting,
                plural(plan.waiting as usize, "autre attend", "autres attendent")
            );
            if plan.waiting_exploited > 0 {
                t += &format!(
                    ", dont {} {} en vrai",
                    plan.waiting_exploited,
                    plural(plan.waiting_exploited as usize, "exploitée", "exploitées")
                );
            }
            t += " : rien à faire pour l'instant, Argonis vous préviendra quand il sortira.";
            ui.label(theme::T_SM.rich(t, theme::SUB));
            let r = ui.link(theme::T_SM.rich("Les voir", theme::PRIMARY));
            if r.clicked() {
                go = Some(Go::Findings(FindingFilter::default()));
            }
        }
    });
    go
}

/// Les actions non urgentes, par projet (dans l'ordre du plan)
fn group<'a>(acts: &[&'a Action]) -> Vec<(String, Vec<&'a Action>)> {
    let mut out: Vec<(String, Vec<&Action>)> = Vec::new();
    for a in acts {
        let p = if a.project.is_empty() { "Autres".to_owned() } else { a.project.clone() };
        match out.iter_mut().find(|(n, _)| *n == p) {
            Some((_, v)) => v.push(a),
            None => out.push((p, vec![a])),
        }
    }
    out
}

/// Une action : quoi faire, où, ce que ça corrige, comment.
fn action_card(ui: &mut egui::Ui, key: impl std::hash::Hash + std::fmt::Debug + Copy, a: &Action) -> Option<Go> {
    let mut go = None;
    let accent = State::of(a).ink();
    let r = ui.scope(|ui| {
        w::card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = theme::S1;
            ui.horizontal(|ui| {
                ui.label(theme::F_MD.rich(&a.title, theme::TEXT));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if w::button_ex(ui, Some(Icon::ChevronRight), "Ses failles", ButtonKind::Secondary, true).clicked()
                        && let Some(t) = a.targets.first()
                    {
                        go = Some(Go::Findings(FindingFilter { target: t.id.clone(), ..Default::default() }));
                    }
                });
            });
            // Où : les cibles, sauf quand le titre le dit déjà
            let where_: Vec<&str> = a.targets.iter().map(|t| t.name.as_str()).collect();
            if !(where_.len() == 1 && a.title.contains(where_[0])) {
                ui.label(theme::T_SM.rich(where_.join(", "), theme::SUB));
            }
            ui.add_space(theme::S3);

            // Le gain : combien de failles disparaissent, et ce qui reste ensuite
            let mut gain = format!(
                "{}{} {}",
                if a.up_to { "jusqu'à " } else { "" },
                a.fixes,
                plural(a.fixes as usize, "faille corrigée", "failles corrigées")
            );
            if a.exploited > 0 {
                gain += &format!(
                    ", dont {} {} en vrai",
                    a.exploited,
                    plural(a.exploited as usize, "exploitée", "exploitées")
                );
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(theme::T_BASE.rich(gain, if a.exploited > 0 { theme::ROSE } else { theme::TEXT }));
                ui.label(theme::T_SM.rich(
                    format!(
                        "·  {} → {} sur {}",
                        a.before,
                        a.after,
                        plural(a.targets.len(), "cette cible", "ces cibles")
                    ),
                    theme::SUB,
                ));
            });
            ui.add_space(theme::S1);
            // La jauge : la part des failles de ces cibles que le geste fait disparaître
            ui.scope(|ui| {
                ui.set_max_width(ui.available_width().min(360.0));
                let part = atlas::Part { label: String::new(), value: num::f32_of_u32(a.fixes), fill: accent };
                atlas::stack(ui, &[part], num::f32_of_u32(a.before.max(a.fixes)), 6.0);
            });
            if !a.steps.is_empty() {
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.spacing_mut().interact_size.y = 20.0;
                    for (i, step) in a.steps.iter().enumerate() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = theme::S2;
                            ui.label(theme::T_MONO_XS.rich(format!("{}.", i + 1), theme::SUB));
                            ui.label(theme::T_SM.rich(step, theme::SUB2));
                        });
                    }
                });
            }
            if !a.command.is_empty() {
                ui.add_space(theme::S2);
                w::inset_box(ui, egui::Margin::symmetric(12, 10), theme::R_SM, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.add(egui::Label::new(theme::T_MONO.rich(&a.command, theme::TEXT)).wrap());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if w::button_ex(ui, None, "Copier", ButtonKind::Secondary, true).clicked() {
                                ui.ctx().copy_text(a.command.clone());
                            }
                        });
                    });
                });
            }
            if !a.links.is_empty() {
                ui.add_space(theme::S2);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::S4;
                    for l in &a.links {
                        ui.hyperlink_to(theme::T_SM.rich(format!("{} ↗", l.label), theme::PRIMARY), &l.url);
                    }
                });
            }
            if !a.vulns.is_empty() {
                ui.add_space(theme::S1);
                egui::CollapsingHeader::new(theme::T_XS.rich("Voir les failles", theme::SUB))
                    .id_salt(("act_vulns", key))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            for v in &a.vulns {
                                if ui.link(theme::T_MONO_XS.rich(v, theme::SUB2)).clicked() {
                                    go = Some(Go::Vuln(v.clone()));
                                }
                            }
                            let more = a.fixes as usize - a.vulns.len().min(a.fixes as usize);
                            if more > 0 {
                                ui.label(theme::T_XS.rich(format!("et {more} autres"), theme::SUB));
                            }
                        });
                    });
            }
        });
    });
    // L'urgence se lit sur le bord : une barre de la couleur de ce qu'il y a à faire
    if a.urgent {
        let rect = r.response.rect;
        let bar = egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + 3.0, rect.bottom()));
        ui.painter().rect_filled(bar, 0.0, accent);
    }
    go
}

/// Le pied : d'où viennent les chiffres, et où est le reste.
fn foot(ui: &mut egui::Ui, s: &Summary) -> Option<Go> {
    let mut go = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.label(theme::T_XS.rich(
            format!(
                "{} failles brutes sur {} cibles : seules celles qui vous concernent comptent ici,",
                s.counts.total(),
                s.targets.len()
            ),
            theme::SUB,
        ));
        if ui.link(theme::T_XS.rich(format!("{} sont écartées", s.noise), theme::SUB2)).clicked() {
            go = Some(Go::Findings(FindingFilter { relevance: "noise".into(), ..Default::default() }));
        }
        ui.label(theme::T_XS.rich("avec leur raison (code jamais exécuté, outil de build…).", theme::SUB));
    });
    go
}

/// Un serveur d'avant le plan d'action : le dire, et mener aux seules failles urgentes.
fn old_server(ui: &mut egui::Ui, s: &Summary) -> Option<Go> {
    let mut go = None;
    w::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = theme::S2;
        let urgent = if s.urgent_relevant > 0 { s.urgent_relevant } else { s.urgent };
        ui.label(theme::F_LG.rich(
            match urgent {
                0 => "Rien d'urgent.".to_owned(),
                n => format!("{n} {} à traiter en urgence.", plural(n as usize, "faille", "failles")),
            },
            theme::TEXT,
        ));
        ui.label(theme::T_SM.rich(
            "Ce serveur Argonis est trop ancien pour calculer le plan d'action (ce qu'il y a à faire, \
             geste par geste) : mettez-le à jour depuis son dashboard.",
            theme::SUB,
        ));
        if urgent > 0 && w::button(ui, "Voir les failles urgentes", ButtonKind::Primary).clicked() {
            go = Some(Go::Findings(FindingFilter { priority: "urgent".into(), ..Default::default() }));
        }
    });
    go
}
