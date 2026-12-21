//! La liste des failles d'un serveur : recherche, filtres, tableau trié et virtualisé, panneau de
//! détail à droite. Seules les failles pertinentes y sont par défaut : le bruit (code jamais
//! exécuté, outil de build…) et les constats écartés ont chacun leur filtre. Ce qu'il y a à faire
//! est sur la vue d'ensemble ; ici, on cherche et on lit.

use crate::common::num;
use argonis_client::model::{Finding, FindingFilter, SEVERITIES};
use eframe::egui;

use super::{detail, server};
use crate::app::App;
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::theme;
use crate::ui::widgets::{self as w, ButtonKind, Col};

// Les clés des colonnes (aussi les clés de tri)
pub const COL_PRIORITY: u8 = 0;
const COL_SEVERITY: u8 = 1;
const COL_SCORE: u8 = 2;
const COL_ID: u8 = 3;
const COL_SUMMARY: u8 = 4;
const COL_PACKAGE: u8 = 5;
const COL_FIXED: u8 = 6;
const COL_TARGET: u8 = 7;
const COL_SEEN: u8 = 8;

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(id) = server::gate(app, ui) else { return };
    // Le panneau de détail se déclare avant le centre
    let detail_open = app.views.get(&id).is_some_and(|v| v.vuln.is_some() || v.vuln_loading);
    if detail_open {
        egui::Panel::right("vuln_detail")
            .default_size(460.0)
            .size_range(340.0..=760.0)
            .resizable(true)
            .frame(egui::Frame::new().inner_margin(egui::Margin { left: 4, right: 12, top: 4, bottom: 12 }))
            .show(ui, |ui| {
                // Une carte qui flotte à droite, comme les autres surfaces
                let card = ui.max_rect();
                crate::ui::gel::surface(
                    ui,
                    card,
                    crate::ui::gel::Style::Raised,
                    (f32::from(theme::R_LG), theme::PANEL),
                    0.0,
                );
                // (peinte avant le contenu du panneau : elle passe dessous)
                ui.set_clip_rect(card);
                let inner = card.shrink(theme::S4);
                ui.scope_builder(egui::UiBuilder::new().max_rect(inner), |ui| detail::show(app, ui, &id));
            });
    }
    let margin = if ui.available_width() < 700.0 { theme::S3 } else { theme::GUTTER };
    egui::Frame::new().inner_margin(egui::Margin::symmetric(num::i8_of(margin), num::i8_of(theme::S4))).show(
        ui,
        |ui| {
            ui.spacing_mut().item_spacing.y = theme::S2;
            list(app, ui, &id);
        },
    );
}

fn list(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let name = app.profile(id).map(|p| p.label().to_owned()).unwrap_or_default();
    let (busy, title) = {
        let v = app.view(id);
        let shown = v.findings_loaded.then_some(v.findings.len());
        (v.loading > 0 || v.connecting, title(shown, &v.filter))
    };
    let mut refresh = false;
    w::page_header(ui, "Failles", &title, &name, |ui| {
        if w::button_ex(ui, Some(Icon::Refresh), "Actualiser", ButtonKind::Secondary, !busy).clicked() {
            refresh = true;
        }
    });
    if refresh {
        app.refresh(id);
    }
    filters(app, ui, id);
    ui.add_space(theme::S1);

    let v = app.view(id);
    if !v.findings_loaded {
        w::skeleton_card(ui, 6);
        return;
    }
    if v.findings.is_empty() {
        w::empty_state(
            ui,
            Icon::Shield,
            "Aucune faille pour ces filtres",
            "Essayez d'élargir la recherche ou d'effacer les filtres.",
        );
        return;
    }
    let selected = v.vuln.as_ref().map(|x| x.id.clone());
    let sort = v.sort;
    let mut rows: Vec<&Finding> = v.findings.iter().collect();
    sort_rows(&mut rows, sort);
    // Le titre dit le nombre ; seule une liste tronquée le redit ici
    let (n, limit) = (rows.len(), v.filter.limit as usize);
    if limit > 0 && n >= limit {
        w::result_count(ui, n, limit);
    }

    let cols = columns();
    let (open, new_sort) = table(ui, &rows, &cols, selected.as_deref(), sort);
    if let Some(key) = new_sort {
        let desc_first = cols.iter().find(|c| c.key == key).is_some_and(|c| c.desc_first);
        let v = app.view(id);
        v.sort = if v.sort.0 == key { (key, !v.sort.1) } else { (key, desc_first) };
    }
    if let Some(vid) = open {
        app.open_vuln(id, &vid);
    }
}

/// Le titre : combien de failles pour ces filtres, et de quelle sorte
fn title(n: Option<usize>, f: &FindingFilter) -> String {
    let Some(n) = n else { return "Failles".to_owned() };
    let what = if f.dismissed {
        if n > 1 { "failles écartées" } else { "faille écartée" }
    } else if f.relevance == "noise" {
        if n > 1 { "failles rangées comme bruit" } else { "faille rangée comme bruit" }
    } else if n > 1 {
        "failles"
    } else {
        "faille"
    };
    // La liste s'arrête à la limite : il y en a peut-être plus
    let more = if f.limit > 0 && n >= f.limit as usize { "+" } else { "" };
    if n == 0 { format!("Aucune {what}") } else { format!("{n}{more} {what}") }
}

/// Les colonnes du tableau des failles ; les moins utiles disparaissent les premières
fn columns() -> [Col; 9] {
    [
        Col {
            key: COL_PRIORITY,
            title: "Priorité",
            min: 112.0,
            sortable: true,
            desc_first: true,
            ..Default::default()
        },
        Col {
            key: COL_SEVERITY,
            title: "Gravité",
            min: 84.0,
            sortable: true,
            desc_first: true,
            priority: 0,
            ..Default::default()
        },
        Col {
            key: COL_SCORE,
            title: "Score",
            min: 64.0,
            align: egui::Align::Max,
            sortable: true,
            desc_first: true,
            priority: 2,
            ..Default::default()
        },
        Col { key: COL_ID, title: "Faille", min: 140.0, sortable: true, ..Default::default() },
        Col { key: COL_SUMMARY, title: "Résumé", min: 160.0, grow: 1.4, priority: 3, ..Default::default() },
        Col { key: COL_PACKAGE, title: "Paquet", min: 150.0, grow: 0.8, sortable: true, ..Default::default() },
        Col { key: COL_FIXED, title: "Corrigé en", min: 110.0, priority: 2, ..Default::default() },
        Col {
            key: COL_TARGET,
            title: "Application",
            min: 130.0,
            grow: 0.6,
            sortable: true,
            priority: 1,
            ..Default::default()
        },
        Col {
            key: COL_SEEN,
            title: "Vue",
            min: 76.0,
            align: egui::Align::Max,
            sortable: true,
            desc_first: true,
            priority: 3,
            ..Default::default()
        },
    ]
}

/// Le tableau : rend la faille cliquée et la colonne dont le titre a été cliqué
fn table(
    ui: &mut egui::Ui,
    rows: &[&Finding],
    cols: &[Col],
    selected: Option<&str>,
    sort: (u8, bool),
) -> (Option<String>, Option<u8>) {
    let mut open: Option<String> = None;
    let mut new_sort = None;
    w::table_frame(ui, |ui| {
        let xs = w::table_layout(ui.cursor().left(), ui.available_width(), cols);
        new_sort = w::table_head(ui, "findings", cols, &xs, sort);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(
            ui,
            theme::TABLE_ROW_H,
            rows.len(),
            |ui, range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for (i, &f) in rows.iter().enumerate().skip(range.start).take(range.len()) {
                    let on = selected == Some(f.vuln_id.as_str());
                    let (rect, resp) =
                        w::table_row(ui, (i, &f.vuln_id, &f.target_id, &f.package), theme::TABLE_ROW_H, on);
                    if ui.is_rect_visible(rect) {
                        paint_row(ui, &xs, rect.center().y, f);
                    }
                    if resp.clicked() {
                        open = Some(f.vuln_id.clone());
                    }
                }
            },
        );
    });
    (open, new_sort)
}

fn sort_rows(rows: &mut [&Finding], (key, desc): (u8, bool)) {
    let sev = |f: &Finding| SEVERITIES.iter().position(|s| *s == f.severity).unwrap_or(SEVERITIES.len());
    rows.sort_by(|a, b| {
        let ord = match key {
            COL_PRIORITY => a.priority.cmp(&b.priority),
            // L'ordre de gravité est celui de SEVERITIES : critique d'abord (indice 0)
            COL_SEVERITY => sev(b).cmp(&sev(a)),
            COL_SCORE => a.score.partial_cmp(&b.score).unwrap_or(std::cmp::Ordering::Equal),
            COL_ID => a.vuln_id.cmp(&b.vuln_id),
            COL_PACKAGE => a.package.to_lowercase().cmp(&b.package.to_lowercase()),
            COL_TARGET => a.target_name.to_lowercase().cmp(&b.target_name.to_lowercase()),
            COL_SEEN => a.first_seen.cmp(&b.first_seen),
            _ => std::cmp::Ordering::Equal,
        };
        let ord = if desc { ord.reverse() } else { ord };
        ord.then_with(|| b.priority.cmp(&a.priority)).then_with(|| a.vuln_id.cmp(&b.vuln_id))
    });
}

fn paint_row(ui: &egui::Ui, xs: &[Option<egui::Rangef>], y: f32, f: &Finding) {
    let at = |key: u8| xs.get(usize::from(key)).copied().flatten();
    if let Some(x) = at(COL_PRIORITY) {
        priority_cell(ui, x, y, f);
    }
    if let Some(x) = at(COL_SEVERITY) {
        w::cell_chip(ui, x, y, theme::severity_label(&f.severity), theme::severity(&f.severity));
    }
    if let Some(x) = at(COL_SCORE) {
        let t = if f.score > 0.0 { format!("{:.1}", f.score) } else { "–".into() };
        w::cell_text(ui, (x, y), egui::Align::Max, &t, (theme::F_SM, theme::TEXT));
    }
    if let Some(x) = at(COL_ID) {
        w::cell_two_lines(
            ui,
            (x, y),
            &f.vuln_id,
            (theme::T_XS.mono().strong(), theme::TEXT),
            f.cves.first().map_or("", |c| c.as_str()),
        );
    }
    if let Some(x) = at(COL_SUMMARY) {
        w::cell_text(ui, (x, y), egui::Align::Min, &f.summary, (theme::T_SM, theme::SUB2));
    }
    if let Some(x) = at(COL_PACKAGE) {
        w::cell_two_lines(
            ui,
            (x, y),
            &f.package_label(),
            (theme::T_SM.strong(), theme::TEXT),
            &format!("{} · {}", f.version, f.ecosystem),
        );
    }
    if let Some(x) = at(COL_FIXED) {
        if f.fixed.is_empty() {
            w::cell_text(ui, (x, y), egui::Align::Min, "aucun correctif", (theme::T_XS, theme::SUB));
        } else {
            w::cell_text(ui, (x, y), egui::Align::Min, &f.fixed, (theme::T_XS.mono(), theme::GREEN));
        }
    }
    if let Some(x) = at(COL_TARGET) {
        let name = if f.coolify_name.is_empty() { &f.target_name } else { &f.coolify_name };
        w::cell_two_lines(ui, (x, y), name, (theme::T_SM, theme::SUB2), &f.node);
    }
    if let Some(x) = at(COL_SEEN) {
        w::cell_text(ui, (x, y), egui::Align::Max, &time::ago(&f.first_seen), (theme::T_XS, theme::SUB));
    }
}

/// Priorité d'un constat : score, niveau et marqueurs (exploitée, exposée, suivi).
pub fn priority_text(f: &Finding) -> (String, String) {
    let mut tags = Vec::new();
    if f.kev {
        tags.push(if f.ransomware { "KEV · rançongiciel" } else { "KEV" });
    }
    if f.exposed {
        tags.push(if f.exposure_unsure { "exposé ?" } else { "exposé" });
    }
    let status = argonis_client::model::status_label(&f.status);
    let second = if !status.is_empty() {
        status.to_owned()
    } else if !tags.is_empty() {
        tags.join(" · ")
    } else if f.epss > 0.0 {
        format!("EPSS {:.0} %", f.epss * 100.0)
    } else {
        String::new()
    };
    (format!("{}  {}", f.priority, f.priority_level), second)
}

fn priority_cell(ui: &egui::Ui, x: egui::Rangef, y: f32, f: &Finding) {
    if f.priority_level.is_empty() {
        w::cell_text(ui, (x, y), egui::Align::Min, "–", (theme::T_SM, theme::SUB)); // serveur antérieur à la priorisation
        return;
    }
    let (head, second) = priority_text(f);
    let c = theme::priority(&f.priority_level);
    let status = argonis_client::model::status_label(&f.status);
    let second_color = if !status.is_empty() {
        theme::PRIMARY
    } else if f.kev || f.exposed {
        theme::ROSE
    } else {
        theme::SUB
    };
    w::cell_two_lines(ui, (x, y), &head, (theme::T_XS.strong(), c), "");
    if !second.is_empty() {
        w::cell_text(ui, (x, y + 9.0), egui::Align::Min, &second, (theme::T_AXIS, second_color));
    }
}

/// Les bascules (exploitées, corrigeables, bruit, écartées) et l'effacement : rend vrai quand
/// la liste doit être relue tout de suite
fn toggles(ui: &mut egui::Ui, f: &mut FindingFilter) -> bool {
    let mut immediate = false;
    w::toolbar(ui, |ui| {
        if w::pill(ui, "Exploitée (KEV)", f.kev_only).clicked() {
            f.kev_only = !f.kev_only;
            immediate = true;
        }
        if w::pill(ui, "Correctif disponible", f.fixable_only).clicked() {
            f.fixable_only = !f.fixable_only;
            immediate = true;
        }
        let noise = f.relevance == "noise";
        if w::pill(ui, "Bruit", noise)
            .on_hover_text(
                "Masquées par défaut : probablement non atteignables ou non utilisées ici (code jamais \
                 exécuté, outil de build, fonctionnalité annexe). Jamais supprimées.",
            )
            .clicked()
        {
            f.relevance = if noise { String::new() } else { "noise".into() };
            immediate = true;
        }
        if w::pill(ui, "Écartées", f.dismissed)
            .on_hover_text("Faux positifs, risques acceptés et reports en cours, décidés dans le dashboard.")
            .clicked()
        {
            f.dismissed = !f.dismissed;
            immediate = true;
        }
        let any = !f.query.is_empty()
            || !f.severity.is_empty()
            || !f.target.is_empty()
            || f.fixable_only
            || f.kev_only
            || f.dismissed
            || !f.relevance.is_empty()
            || !f.priority.is_empty();
        if any && w::button(ui, "Effacer les filtres", ButtonKind::Ghost).clicked() {
            let limit = f.limit;
            *f = FindingFilter { limit, ..Default::default() };
            immediate = true;
        }
    });
    immediate
}

fn filters(app: &mut App, ui: &mut egui::Ui, id: &str) {
    let targets: Vec<(String, String)> = app
        .view(id)
        .summary
        .as_ref()
        .map(|s| s.targets.iter().map(|t| (t.id.clone(), format!("{} ({})", t.display_name(), t.node))).collect())
        .unwrap_or_default();
    let mut changed_text = false;
    let mut immediate = false;
    {
        let v = app.view(id);
        let narrow = ui.available_width() < 640.0;
        w::toolbar(ui, |ui| {
            changed_text |= w::search_field(
                ui,
                &mut v.filter.query,
                "Rechercher : faille, CVE, paquet…",
                if narrow { ui.available_width() } else { 280.0 },
            )
            .changed();
            let sev: Vec<(String, String)> = std::iter::once((String::new(), "Toutes gravités".to_owned()))
                .chain(SEVERITIES.iter().map(|s| (s.to_string(), theme::severity_plural(s).to_owned())))
                .collect();
            immediate |= w::select(ui, "sev", &mut v.filter.severity, &sev, 150.0);
            let tgt: Vec<(String, String)> = std::iter::once((String::new(), "Toutes les applications".to_owned()))
                .chain(targets.iter().cloned())
                .collect();
            immediate |= w::select(ui, "target", &mut v.filter.target, &tgt, 230.0);
            let prio: Vec<(String, String)> = std::iter::once((String::new(), "Toutes priorités".to_owned()))
                .chain(["urgent", "haute", "moyenne"].iter().map(|l| (l.to_string(), format!("{l} et plus"))))
                .collect();
            immediate |= w::select(ui, "prio", &mut v.filter.priority, &prio, 160.0);
        });
        immediate |= toggles(ui, &mut v.filter);
        if changed_text {
            v.filter_dirty = Some(std::time::Instant::now());
        }
    }
    if immediate {
        app.load_findings(id);
    }
}

#[cfg(test)]
mod title_tests {
    use super::*;

    #[test]
    fn title_says_when_the_list_is_cut() {
        let f = FindingFilter { limit: 500, ..Default::default() };
        assert_eq!(title(Some(500), &f), "500+ failles");
        assert_eq!(title(Some(8), &f), "8 failles");
        assert_eq!(title(Some(0), &f), "Aucune faille");
        assert_eq!(title(None, &f), "Failles");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_supposed_exposure_is_marked_as_unsure() {
        let mut f = Finding { priority: 74, priority_level: "urgent".into(), exposed: true, ..Finding::default() };
        assert_eq!(priority_text(&f).1, "exposé");
        f.exposure_unsure = true;
        assert_eq!(priority_text(&f).1, "exposé ?");
        f.kev = true;
        assert_eq!(priority_text(&f).1, "KEV · exposé ?");
    }
}
