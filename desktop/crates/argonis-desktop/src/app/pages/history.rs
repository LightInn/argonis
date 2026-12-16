//! L'historique, comme la page du dashboard : ce qui a changé d'une analyse à l'autre. La frise
//! des 30 derniers jours (traitées vers le haut, nouvelles vers le bas), le bilan de la semaine,
//! puis le journal, jour par jour : failles corrigées, apparues, cibles retirées, décisions.
//! Seules les failles pertinentes comptent ; le bruit a son interrupteur.

use argonis_client::model::{FindingFilter, History, HistoryEvent, HistoryQuery};
use eframe::egui;

use super::server;
use crate::app::App;
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind, Col};
use crate::ui::{atlas, theme};

enum Go {
    Query(HistoryQuery),
    More,
    Refresh,
    Findings(FindingFilter),
    Vuln(String),
}

const KINDS: [(&str, &str); 4] =
    [("", "Tout"), ("resolved", "Traitées"), ("new", "Nouvelles"), ("triage", "Décisions")];
const PERIODS: [(&str, &str); 4] = [("1", "Aujourd'hui"), ("7", "7 jours"), ("30", "30 jours"), ("all", "Tout")];
const WEEKDAYS: [&str; 7] = ["Dimanche", "Lundi", "Mardi", "Mercredi", "Jeudi", "Vendredi", "Samedi"];
const MONTHS: [&str; 12] = [
    "janvier",
    "février",
    "mars",
    "avril",
    "mai",
    "juin",
    "juillet",
    "août",
    "septembre",
    "octobre",
    "novembre",
    "décembre",
];

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(id) = server::gate(app, ui) else { return };
    let (hist, q, unsupported, busy, error) = {
        let v = app.view(&id);
        (v.history.clone(), v.history_q.clone(), v.history_unsupported, v.history_busy, v.error.clone())
    };
    if hist.is_none() && !unsupported && !busy {
        app.refresh_history(&id, false);
    }
    let name = app.profile(&id).map(|p| p.name.clone()).unwrap_or_default();
    let mut go: Option<Go> = None;
    w::page(ui, |ui| {
        w::page_header(ui, "Historique", &name, "Ce qui a changé d'une analyse à l'autre", |ui| {
            if w::button_ex(ui, Some(Icon::Refresh), "Actualiser", ButtonKind::Secondary, !busy).clicked() {
                go = Some(Go::Refresh);
            }
        });
        if let Some(e) = &error
            && w::error_banner(ui, e, Some("Réessayer"))
        {
            go = Some(Go::Refresh);
        }
        if unsupported {
            w::card(ui, |ui| {
                ui.label(theme::F_MD.rich("Ce serveur ne tient pas encore d'historique", theme::TEXT));
                ui.label(theme::T_SM.rich(
                    "Mettez à jour Argonis sur le serveur : il notera alors, à chaque analyse, les failles qui \
                     disparaissent et celles qui arrivent.",
                    theme::SUB,
                ));
            });
            return;
        }
        let Some(h) = hist else {
            w::skeleton_card(ui, 6);
            return;
        };
        if h.since.is_empty() {
            w::empty_state(
                ui,
                Icon::History,
                "Le suivi commence à la prochaine analyse complète",
                "Argonis retiendra alors les failles présentes, puis notera à chaque analyse celles qui \
                 disparaissent et celles qui arrivent.",
            );
            return;
        }
        let clock = Clock::new(h.utc_offset_minutes);
        atlas_card(ui, &h, &q, &clock, &mut go);
        ui.add_space(theme::S2);
        kpis(ui, &h, &q, &clock, &mut go);
        ui.add_space(theme::S4);
        journal(ui, &h, &q, &clock, busy, &mut go);
    });
    match go {
        Some(Go::Query(nq)) => {
            app.view(&id).history_q = nq;
            app.refresh_history(&id, false);
        }
        Some(Go::More) => app.refresh_history(&id, true),
        Some(Go::Refresh) => app.refresh_history(&id, false),
        Some(Go::Findings(f)) => app.show_findings(&id, f),
        Some(Go::Vuln(vid)) => {
            app.show_findings(&id, FindingFilter { query: vid.clone(), relevance: "all".into(), ..Default::default() });
            app.open_vuln(&id, &vid);
        }
        None => {}
    }
}

/// L'heure du serveur : c'est elle qui découpe les jours de la frise et du journal.
struct Clock {
    offset: i64,
    today: i64,
}

impl Clock {
    fn new(offset_minutes: i32) -> Self {
        let offset = offset_minutes as i64 * 60;
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        Clock { offset, today: (now + offset).div_euclid(86_400) }
    }

    /// (jour depuis 1970, secondes dans la journée), à l'heure du serveur
    fn local(&self, at: &str) -> Option<(i64, i64)> {
        let t = time::parse(at)?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64 + self.offset;
        Some((t.div_euclid(86_400), t.rem_euclid(86_400)))
    }

    fn day_str(days: i64) -> String {
        let (y, m, d) = civil(days);
        format!("{y:04}-{m:02}-{d:02}")
    }

    /// « Aujourd'hui », « Hier » ou « Lundi 14 décembre »
    fn label(&self, days: i64) -> String {
        match self.today - days {
            0 => "Aujourd'hui".into(),
            1 => "Hier".into(),
            _ => {
                let (_, m, d) = civil(days);
                format!("{} {d} {}", WEEKDAYS[(days + 4).rem_euclid(7) as usize], MONTHS[(m - 1) as usize])
            }
        }
    }

    fn label_of(&self, day: &str) -> String {
        match parse_day(day) {
            Some(d) => self.label(d),
            None => day.into(),
        }
    }
}

/// Jours depuis 1970 → (année, mois, jour) (Howard Hinnant)
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// AAAA-MM-JJ → jours depuis 1970
fn parse_day(s: &str) -> Option<i64> {
    let (y, m, d): (i64, i64, i64) =
        (s.get(0..4)?.parse().ok()?, s.get(5..7)?.parse().ok()?, s.get(8..10)?.parse().ok()?);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn count(n: u32, one: &str, many: &str) -> String {
    format!("{n} {}", if n > 1 { many } else { one })
}

/// « moins d'un jour », « 3 j »
fn days_text(hours: f64) -> String {
    match hours {
        h if h <= 0.0 => "—".into(),
        h if h < 24.0 => "moins d'un jour".into(),
        h => format!("{} j", (h / 24.0).round() as i64),
    }
}

fn short_day(day: &str) -> String {
    match parse_day(day) {
        Some(d) => {
            let (_, m, dd) = civil(d);
            let name: String = MONTHS[(m - 1) as usize].chars().collect();
            if name.chars().count() > 4 {
                format!("{dd} {}.", name.chars().take(3).collect::<String>())
            } else {
                format!("{dd} {name}")
            }
        }
        None => day.into(),
    }
}

fn with_day(q: &HistoryQuery, day: String) -> HistoryQuery {
    HistoryQuery { day, period: String::new(), offset: 0, ..q.clone() }
}

fn atlas_card(ui: &mut egui::Ui, h: &History, q: &HistoryQuery, clock: &Clock, go: &mut Option<Go>) {
    w::card(ui, |ui| {
        let mut picked: Option<usize> = None;
        w::columns2(
            ui,
            820.0,
            theme::S6,
            0.6,
            |ui| {
                let days: Vec<atlas::Day> = h
                    .days
                    .iter()
                    .map(|d| {
                        let mut tip = format!(
                            "{} · {}, {}",
                            clock.label_of(&d.day),
                            count(d.resolved, "traitée", "traitées"),
                            count(d.new, "nouvelle", "nouvelles")
                        );
                        if d.triaged > 0 {
                            tip += &format!(", {}", count(d.triaged, "décision", "décisions"));
                        }
                        if d.open >= 0 {
                            tip += &format!(" · {} à traiter le soir", d.open);
                        }
                        atlas::Day {
                            resolved: d.resolved,
                            new: d.new,
                            new_fill: if d.new_severity.is_empty() {
                                theme::STONE
                            } else {
                                theme::severity(&d.new_severity)
                            },
                            tip,
                        }
                    })
                    .collect();
                let selected = h.days.iter().position(|d| !q.day.is_empty() && d.day == q.day);
                let first = h.days.first().map(|d| short_day(&d.day)).unwrap_or_default();
                picked = atlas::frieze(ui, &days, selected, &first, "aujourd'hui");
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::S2;
                    w::dot_label(ui, theme::GREEN, "traitées", theme::T_XS, theme::SUB);
                    ui.add_space(theme::S2);
                    for c in [theme::ROSE, theme::ORANGE, theme::GOLD] {
                        w::dot(ui, c);
                    }
                    ui.label(theme::T_XS.rich("nouvelles, à la couleur de la plus grave", theme::SUB));
                });
            },
            |ui| {
                let wk = &h.week;
                ui.label(theme::T_CARD_HEAD.rich("7 derniers jours", theme::SUB));
                ui.add_space(theme::S1);
                let net = wk.resolved as i64 - wk.new as i64;
                let (tail, color) = match net {
                    n if n > 0 => (format!("{n} de moins."), theme::GREEN),
                    n if n < 0 => (format!("{} de plus.", -n), theme::ROSE),
                    _ => ("autant qu'avant.".to_string(), theme::SUB2),
                };
                ui.label(theme::F_LG.rich(
                    format!(
                        "{}, {} :",
                        count(wk.resolved, "faille traitée", "failles traitées"),
                        count(wk.new, "nouvelle", "nouvelles")
                    ),
                    theme::TEXT,
                ));
                ui.label(theme::F_LG.rich(tail, color));
                ui.add_space(theme::S2);
                let mut text = String::new();
                if h.opened_this_week > 0 {
                    text += &format!(
                        "{}. ",
                        count(
                            h.opened_this_week,
                            "apparue cette semaine est encore ouverte",
                            "apparues cette semaine sont encore ouvertes"
                        )
                    );
                }
                text += &format!(
                    "Sur 30 jours : {}, dont {} par une mise à jour et {} avec la cible retirée ; {}.",
                    count(h.month.resolved, "traitée", "traitées"),
                    h.month.fixed,
                    h.month.gone,
                    count(h.month.new, "nouvelle", "nouvelles")
                );
                ui.label(theme::T_SM.rich(text, theme::SUB2));
                ui.add_space(theme::S1);
                ui.label(theme::T_XS.rich(
                    format!("Suivi depuis le {}. Seules les failles pertinentes comptent.", time::date(&h.since)),
                    theme::SUB,
                ));
            },
        );
        if let Some(i) = picked {
            let day = h.days[i].day.clone();
            // Un second clic sur le jour choisi revient à la semaine
            *go = Some(Go::Query(if q.day == day {
                HistoryQuery { day: String::new(), period: "7".into(), offset: 0, ..q.clone() }
            } else {
                with_day(q, day)
            }));
        }
    });
}

fn kpis(ui: &mut egui::Ui, h: &History, q: &HistoryQuery, clock: &Clock, go: &mut Option<Go>) {
    let today = Clock::day_str(clock.today);
    let urgent =
        if h.urgent > 0 { format!("dont {}", count(h.urgent, "urgente", "urgentes")) } else { "rien d'urgent".into() };
    let median_days = (h.median_fix_hours / 24.0).round() as u32;
    let median_hint = match (h.median_fix_hours, h.resolved_all_time) {
        (x, _) if x <= 0.0 => "délai médian de correction".to_string(),
        (x, n) if x < 24.0 => format!("moins d'un jour : délai médian de correction, sur {n}"),
        (_, n) => format!("jours : délai médian de correction, sur {n}"),
    };
    let (cols, cw) = w::grid_fit(ui.available_width(), 200.0, theme::GAP, 4);
    let tiles: [(&str, u32, egui::Color32, String); 4] = [
        ("À traiter", h.open, if h.urgent > 0 { theme::ROSE } else { theme::TEXT }, urgent),
        ("Traitées aujourd'hui", h.today.resolved, theme::GREEN, "par une mise à jour ou un retrait".into()),
        ("Nouvelles aujourd'hui", h.today.new, theme::ORANGE, "apparues à l'analyse".into()),
        ("Délai médian", median_days, theme::TEXT, median_hint),
    ];
    for row in tiles.chunks(cols) {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = theme::GAP;
            for (caption, value, color, hint) in row {
                ui.allocate_ui_with_layout(egui::vec2(cw, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_width(cw);
                    let r = w::stat_tile(ui, ("hist_kpi", caption), caption, *value, *color, hint);
                    if r.clicked() {
                        *go = Some(match *caption {
                            "À traiter" => Go::Findings(FindingFilter::default()),
                            c if c.ends_with("aujourd'hui") => Go::Query(with_day(q, today.clone())),
                            _ => Go::Query(HistoryQuery { kind: "resolved".into(), ..q.clone() }),
                        });
                    }
                });
            }
        });
    }
}

fn journal(ui: &mut egui::Ui, h: &History, q: &HistoryQuery, clock: &Clock, busy: bool, go: &mut Option<Go>) {
    w::section_title(ui, "Journal", if busy { "lecture…" } else { "" });
    w::toolbar(ui, |ui| {
        let kind = KINDS.iter().position(|(k, _)| *k == q.kind).unwrap_or(0);
        let labels: Vec<&str> = KINDS.iter().map(|(_, l)| *l).collect();
        if let Some(i) = w::segmented(ui, "hist_kind", &labels, kind) {
            *go = Some(Go::Query(HistoryQuery { kind: KINDS[i].0.into(), offset: 0, ..q.clone() }));
        }
        let period = if q.day.is_empty() {
            PERIODS.iter().position(|(p, _)| *p == q.period || (q.period.is_empty() && *p == "7")).unwrap_or(1)
        } else {
            usize::MAX
        };
        let labels: Vec<&str> = PERIODS.iter().map(|(_, l)| *l).collect();
        if let Some(i) = w::segmented(ui, "hist_period", &labels, period) {
            *go = Some(Go::Query(HistoryQuery {
                period: PERIODS[i].0.into(),
                day: String::new(),
                offset: 0,
                ..q.clone()
            }));
        }
        if !q.day.is_empty()
            && w::pill(ui, &format!("{}  ×", clock.label_of(&q.day)), true)
                .on_hover_text("Revenir aux 7 derniers jours")
                .clicked()
        {
            *go = Some(Go::Query(HistoryQuery { day: String::new(), period: "7".into(), offset: 0, ..q.clone() }));
        }
        if !q.target.is_empty() {
            let name =
                h.events.iter().find(|e| e.target_id == q.target).map_or(q.target.as_str(), |e| e.target_name.as_str());
            if w::pill(ui, &format!("{name}  ×"), true).on_hover_text("Toutes les cibles").clicked() {
                *go = Some(Go::Query(HistoryQuery { target: String::new(), offset: 0, ..q.clone() }));
            }
        }
        let mut noise = q.noise;
        ui.add_space(theme::S2);
        if w::switch(ui, &mut noise)
            .on_hover_text("Montrer aussi les failles probablement hors d'atteinte ou non utilisées")
            .changed()
        {
            *go = Some(Go::Query(HistoryQuery { noise, offset: 0, ..q.clone() }));
        }
        ui.label(theme::T_13.rich("bruit compris", theme::SUB2));
    });
    ui.add_space(theme::S1);
    if h.events.is_empty() {
        w::empty_state(
            ui,
            Icon::History,
            "Rien sur cette période",
            if q.noise {
                "Essayez une période plus longue."
            } else {
                "Parmi les failles pertinentes. Activez « bruit compris » pour tout voir."
            },
        );
        return;
    }
    // Les événements, groupés par jour (heure du serveur)
    let mut groups: Vec<(i64, Vec<(i64, &HistoryEvent)>)> = Vec::new();
    for e in &h.events {
        let (day, secs) = clock.local(&e.at).unwrap_or((0, 0));
        match groups.last_mut() {
            Some((d, v)) if *d == day => v.push((secs, e)),
            _ => groups.push((day, vec![(secs, e)])),
        }
    }
    let cols = [
        Col { key: 0, title: "Heure", min: 52.0, max: 56.0, ..Default::default() },
        Col { key: 1, title: "Évènement", min: 120.0, max: 150.0, ..Default::default() },
        Col { key: 2, title: "Faille", min: 150.0, grow: 1.2, ..Default::default() },
        Col { key: 3, title: "Paquet", min: 170.0, grow: 1.4, priority: 1, ..Default::default() },
        Col { key: 4, title: "Cible", min: 140.0, grow: 1.0, ..Default::default() },
        Col {
            key: 5,
            title: "Ouverte",
            min: 70.0,
            max: 110.0,
            align: egui::Align::Max,
            priority: 2,
            ..Default::default()
        },
    ];
    w::table_frame(ui, |ui| {
        let r = ui.max_rect();
        let xs = w::table_layout(r.left(), ui.available_width(), &cols);
        w::table_head(ui, "hist", &cols, &xs, (u8::MAX, false));
        for (day, evs) in &groups {
            let fixed = evs.iter().filter(|(_, e)| e.resolves()).count() as u32;
            let new = evs.iter().filter(|(_, e)| e.kind == "new").count() as u32;
            let rect = w::table_row_static(ui, 34.0);
            let mut note = Vec::new();
            if fixed > 0 {
                note.push(count(fixed, "traitée", "traitées"));
            }
            if new > 0 {
                note.push(count(new, "nouvelle", "nouvelles"));
            }
            let x = egui::Rangef::new(rect.left() + w::TABLE_PAD, rect.right() - w::TABLE_PAD);
            let head = clock.label(*day).to_uppercase();
            w::cell_text(ui, x, rect.center().y, egui::Align::Min, &head, theme::T_CARD_HEAD, theme::TEXT);
            if !note.is_empty() {
                w::cell_text(ui, x, rect.center().y, egui::Align::Max, &note.join(" · "), theme::T_XS, theme::SUB);
            }
            for (secs, e) in evs {
                row(ui, &xs, *secs, e, go, q);
            }
        }
    });
    if h.more {
        ui.add_space(theme::S2);
        if w::button_ex(ui, None, "Plus ancien", ButtonKind::Secondary, !busy).clicked() {
            *go = Some(Go::More);
        }
    }
}

fn row(
    ui: &mut egui::Ui,
    xs: &[Option<egui::Rangef>],
    secs: i64,
    e: &HistoryEvent,
    go: &mut Option<Go>,
    q: &HistoryQuery,
) {
    let tall = !e.note.is_empty();
    let (rect, resp) =
        w::table_row(ui, ("hist_ev", &e.at, &e.kind, &e.target_id, &e.vuln_id), if tall { 62.0 } else { 48.0 }, false);
    let y = if tall { rect.top() + 24.0 } else { rect.center().y };
    let (label, color) = match e.kind.as_str() {
        "new" => ("nouvelle", theme::ORANGE),
        "fixed" => ("corrigée", theme::GREEN),
        "removed" => ("paquet retiré", theme::GREEN),
        "gone" => ("cible retirée", theme::SUB2),
        "withdrawn" => ("avis révisé", theme::SUB2),
        _ => (
            match e.status.as_str() {
                "in_progress" => "en cours",
                "postponed" => "reportée",
                "accepted" => "risque accepté",
                "false_positive" => "faux positif",
                "open" => "rouverte",
                _ => "décision",
            },
            theme::PRIMARY_SOFT,
        ),
    };
    if let Some(x) = xs[0] {
        let t = format!("{:02}:{:02}", secs / 3600, secs % 3600 / 60);
        w::cell_text(ui, x, y, egui::Align::Min, &t, theme::T_MONO_XS, theme::SUB);
    }
    if let Some(x) = xs[1] {
        w::cell_chip(ui, x, y, label, color);
    }
    if let Some(x) = xs[2] {
        let mut sub = String::new();
        if !e.severity.is_empty() {
            sub += theme::severity_label(&e.severity);
        }
        if e.kev {
            sub += if sub.is_empty() { "exploitée" } else { " · exploitée" };
        }
        w::cell_two_lines(ui, x, y, &e.vuln_id, theme::T_MONO, theme::TEXT, &sub);
    }
    if let Some(x) = xs[3]
        && !e.package.is_empty()
    {
        let ver =
            if e.to_version.is_empty() { e.version.clone() } else { format!("{} → {}", e.version, e.to_version) };
        w::cell_two_lines(ui, x, y, &e.package, theme::T_SM.strong(), theme::TEXT, &ver);
    }
    if let Some(x) = xs[4] {
        w::cell_two_lines(ui, x, y, &e.target_name, theme::T_SM, theme::TEXT, &e.project);
    }
    if let Some(x) = xs[5]
        && e.resolves()
        && e.open_hours > 0.0
    {
        w::cell_text(ui, x, y, egui::Align::Max, &days_text(e.open_hours), theme::T_MONO_XS, theme::SUB);
    }
    if tall && let Some(x) = xs[2] {
        let span = egui::Rangef::new(x.min, rect.right() - w::TABLE_PAD);
        w::cell_text(ui, span, rect.bottom() - 13.0, egui::Align::Min, &e.note, theme::T_XS, theme::SUB);
    }
    let resp = resp.on_hover_text("Ouvrir la fiche de la faille · clic droit : le journal de cette cible");
    if resp.clicked() {
        *go = Some(Go::Vuln(e.vuln_id.clone()));
    }
    if resp.secondary_clicked() && !e.target_id.is_empty() {
        *go = Some(Go::Query(HistoryQuery { target: e.target_id.clone(), offset: 0, ..q.clone() }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_round_trip() {
        for s in ["1970-01-01", "2000-02-29", "2026-12-16", "2027-03-01"] {
            assert_eq!(Clock::day_str(parse_day(s).unwrap()), s);
        }
        assert_eq!(parse_day("1970-01-01"), Some(0));
        // Le 16 décembre 2026 est un mercredi
        assert_eq!(WEEKDAYS[(parse_day("2026-12-16").unwrap() + 4).rem_euclid(7) as usize], "Mercredi");
        assert_eq!(short_day("2026-11-17"), "17 nov.");
        assert_eq!(short_day("2026-05-02"), "2 mai");
    }

    #[test]
    fn local_time_uses_server_offset() {
        let c = Clock { offset: 3600, today: 0 };
        // 23:30 UTC le 1er janvier 1970 = 00:30 le 2 à Paris
        assert_eq!(c.local("1970-01-01T23:30:00Z"), Some((1, 1800)));
        assert_eq!(days_text(5.0), "moins d'un jour");
        assert_eq!(days_text(72.0), "3 j");
    }
}
