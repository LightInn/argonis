//! « Qu'est-ce qui a changé ? » : un évènement par ligne (apparue, corrigée, décision…), à
//! l'heure du serveur, qui découpe les jours.

use std::borrow::Cow;

use argonis_client::model::{History, HistoryEvent, status_label};

use super::{Act, Block, Detail, Intent, SEVERITY_CHOICES, priority_tone, severity_tone};
use crate::common::{num, time};
use crate::table::filter::{Group, Op, Rule};
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::table::{Cell, Column, Field, Kind, Rows, Schema, Shape, Tone, Value, key_of};
use crate::ui::icons::Icon;

const KINDS: &[(&str, &str)] = &[
    ("new", "Apparue"),
    ("fixed", "Corrigée"),
    ("removed", "Paquet retiré"),
    ("gone", "Cible retirée"),
    ("withdrawn", "Avis révisé"),
    ("triage", "Décision"),
    ("added", "Cible ajoutée"),
    ("widened", "Mieux reconnue"),
];

const AT: usize = 0;
const KIND: usize = 1;
const VULN: usize = 2;
const PACKAGE: usize = 3;
const TARGET: usize = 4;
const PRIORITY: usize = 5;
const SEVERITY: usize = 6;
const NOTE: usize = 7;
const PROJECT: usize = 8;
const RELEVANCE: usize = 9;
const KEV: usize = 10;

pub static SCHEMA: Schema = Schema {
    id: "journal",
    fields: &[
        Field::new("at", "Quand", Kind::Date),
        Field::choice("kind", "Évènement", KINDS),
        Field::new("vuln", "Faille", Kind::Text),
        Field::new("package", "Paquet", Kind::Text),
        Field::new("target", "Cible", Kind::Text),
        Field::new("priority", "Priorité", Kind::Number),
        Field::choice("severity", "Gravité", SEVERITY_CHOICES),
        Field::new("note", "Note", Kind::Text),
        Field::new("project", "Projet", Kind::Text),
        Field::new("relevant", "Pertinente", Kind::Bool),
        Field::new("kev", "Exploitée", Kind::Bool),
    ],
    columns: &[
        Column::new(AT, 150.0, Shape::Lines),
        Column::new(KIND, 140.0, Shape::Dot),
        Column::new(VULN, 260.0, Shape::Lines).flex(2.0),
        Column::new(PACKAGE, 200.0, Shape::Lines).flex(1.0),
        Column::new(TARGET, 170.0, Shape::Lines).flex(1.0),
        Column::new(PRIORITY, 92.0, Shape::Score),
        Column::new(NOTE, 200.0, Shape::Text).hidden(),
        Column::new(SEVERITY, 100.0, Shape::Badge).hidden(),
    ],
    row_height: 52.0,
    selectable: true,
};

pub fn presets() -> Vec<Preset> {
    // Le bruit est chargé avec le reste : ces presets le masquent, sauf pour les décisions
    let mine = || Group::any_of(vec![Rule::new("relevant", Op::Is, &["true"]), Rule::new("kind", Op::Is, &["triage"])]);
    let of = |name: &str, rules: Vec<Rule>| {
        let mut filter = mine();
        for r in rules {
            filter.and(r);
        }
        Preset::new(name, filter, vec![SortKey::desc("at")])
    };
    vec![
        of("7 jours", vec![Rule::new("at", Op::Within, &["7"])]),
        of("Traitées", vec![Rule::new("kind", Op::Is, &["fixed", "removed", "gone", "withdrawn"])]),
        of("Apparues", vec![Rule::new("kind", Op::Is, &["new"])]),
        of("Décisions", vec![Rule::new("kind", Op::Is, &["triage"])]),
        of("30 jours", vec![Rule::new("at", Op::Within, &["30"])]),
        Preset::new("Tout", Group::default(), vec![SortKey::desc("at")]),
    ]
}

/// L'heure du serveur : c'est elle qui découpe les jours
#[derive(Clone, Copy, Debug)]
pub struct Clock {
    offset: i64,
    today: i64,
}

impl Clock {
    pub fn new(offset_minutes: i32, now: i64) -> Self {
        let offset = i64::from(offset_minutes) * 60;
        Self { offset, today: (now + offset).div_euclid(86_400) }
    }

    /// (« Aujourd'hui », « Hier » ou « Lun. 14 déc. », « 14:02 »)
    pub fn label(&self, at: &str) -> Option<(String, String)> {
        let t = time::secs(at)? + self.offset;
        let (day, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
        let name = match self.today - day {
            0 => "Aujourd'hui".to_owned(),
            1 => "Hier".to_owned(),
            _ => date_label(day),
        };
        Some((name, format!("{:02}:{:02}", secs / 3600, secs % 3600 / 60)))
    }
}

const WEEKDAYS: [&str; 7] = ["Dim.", "Lun.", "Mar.", "Mer.", "Jeu.", "Ven.", "Sam."];
const MONTHS: [&str; 12] =
    ["janv.", "févr.", "mars", "avril", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."];

/// « Lun. 14 déc. » depuis un jour compté depuis 1970
fn date_label(days: i64) -> String {
    let (_, m, d) = civil(days);
    let weekday = WEEKDAYS.get(num::usize_of_i64((days + 4).rem_euclid(7))).copied().unwrap_or_default();
    let month = MONTHS.get(num::usize_of_i64(m - 1)).copied().unwrap_or_default();
    format!("{weekday} {d} {month}")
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

pub struct Journal<'a> {
    pub history: &'a History,
    pub clock: Clock,
}

impl Journal<'_> {
    fn at(&self, row: usize) -> Option<&HistoryEvent> {
        self.history.events.get(row)
    }
}

/// Ce qui est arrivé, en un mot
fn kind_label(e: &HistoryEvent) -> &str {
    if e.kind == "triage" {
        return match e.status.as_str() {
            "in_progress" => "En cours",
            "postponed" => "Reportée",
            "accepted" => "Risque accepté",
            "false_positive" => "Faux positif",
            "open" => "Rouverte",
            _ => "Décision",
        };
    }
    KINDS.iter().find(|(c, _)| *c == e.kind).map_or(e.kind.as_str(), |(_, l)| l)
}

fn kind_tone(kind: &str) -> Tone {
    match kind {
        "new" => Tone::High,
        "fixed" | "removed" => Tone::Ok,
        "triage" => Tone::Accent,
        _ => Tone::Muted,
    }
}

/// « 2.4.1 → 2.4.9 », ou la seule version
fn versions(e: &HistoryEvent) -> String {
    if e.to_version.is_empty() { e.version.clone() } else { format!("{} → {}", e.version, e.to_version) }
}

/// La faille, le geste décidé, ou à défaut le libellé du serveur. Le libellé d'un évènement de
/// faille répète la colonne « Évènement » : il n'est pas montré.
fn subject(e: &HistoryEvent) -> (&str, &str) {
    if !e.action_title.is_empty() {
        (&e.action_title, "geste entier")
    } else if e.vuln_id.is_empty() {
        (&e.label, "")
    } else {
        (&e.vuln_id, "")
    }
}

fn is_relevant(e: &HistoryEvent) -> bool {
    matches!(e.relevance.as_str(), "" | "relevant")
}

impl Rows for Journal<'_> {
    fn len(&self) -> usize {
        self.history.events.len()
    }

    fn value(&self, row: usize, field: usize) -> Value<'_> {
        let Some(e) = self.at(row) else { return Value::Empty };
        match field {
            AT => time::secs(&e.at).map_or(Value::Empty, Value::Date),
            KIND => Value::text(e.kind.as_str()),
            VULN => Value::text(subject(e).0),
            PACKAGE => Value::text(e.package.as_str()),
            TARGET => Value::text(e.target_name.as_str()),
            PRIORITY if e.priority > 0 => Value::Number(f64::from(e.priority)),
            SEVERITY => Value::text(e.severity.as_str()),
            NOTE => Value::text(e.note.as_str()),
            PROJECT => Value::text(e.project.as_str()),
            RELEVANCE => Value::Bool(is_relevant(e)),
            KEV => Value::Bool(e.kev),
            _ => Value::Empty,
        }
    }

    fn cell(&self, row: usize, field: usize) -> Cell<'_> {
        let Some(e) = self.at(row) else { return Cell::Empty };
        match field {
            AT => self
                .clock
                .label(&e.at)
                .map_or(Cell::Empty, |(day, hour)| Cell::Lines(Cow::Owned(day), Cow::Owned(hour), Tone::Muted)),
            KIND => Cell::Dot(Cow::Borrowed(kind_label(e)), kind_tone(&e.kind)),
            VULN => {
                let (top, bottom) = subject(e);
                Cell::Lines(Cow::Borrowed(top), Cow::Borrowed(bottom), Tone::Muted)
            }
            PACKAGE => Cell::Lines(Cow::Borrowed(&e.package), Cow::Owned(versions(e)), Tone::Muted),
            TARGET => Cell::Lines(Cow::Borrowed(&e.target_name), Cow::Borrowed(&e.project), Tone::Muted),
            PRIORITY if e.priority > 0 => Cell::Score(e.priority, priority_tone(e.priority)),
            SEVERITY => Cell::Badge(
                Cow::Borrowed(SCHEMA.fields.get(SEVERITY).map_or("", |s| s.choice_label(&e.severity))),
                severity_tone(&e.severity),
            ),
            NOTE => Cell::Text(Cow::Borrowed(&e.note), Tone::Muted),
            _ => Cell::Empty,
        }
    }

    fn key(&self, row: usize) -> u64 {
        self.at(row).map_or(0, |e| key_of(&[&e.at, &e.kind, &e.target_id, &e.vuln_id, &e.package, &e.action_id]))
    }
}

pub fn detail(j: &Journal<'_>, row: usize) -> Option<Detail> {
    let e = j.at(row)?;
    let mut facts = Vec::new();
    if let Some((day, hour)) = j.clock.label(&e.at) {
        facts.push(("Quand", format!("{day} à {hour}"), Tone::Neutral));
    }
    for (label, value) in [("Cible", &e.target_name), ("Projet", &e.project), ("Paquet", &e.package)] {
        if !value.is_empty() {
            facts.push((label, value.clone(), Tone::Neutral));
        }
    }
    if !e.version.is_empty() {
        facts.push(("Version", versions(e), Tone::Neutral));
    }
    if e.resolves() && e.open_hours > 0.0 {
        facts.push(("Restée ouverte", open_for(e.open_hours), Tone::Neutral));
    }
    if e.kind == "triage" && !status_label(&e.status).is_empty() {
        facts.push(("Décision", status_label(&e.status).to_owned(), Tone::Accent));
    }
    let mut blocks = vec![Block::Facts(facts)];
    if !e.note.is_empty() {
        blocks.push(Block::Heading("Raison".into()));
        blocks.push(Block::Text(e.note.clone(), Tone::Neutral));
    }
    let (title, subtitle) = subject(e);
    Some(Detail {
        title: title.to_owned(),
        subtitle: subtitle.to_owned(),
        badges: vec![(kind_label(e).to_owned(), kind_tone(&e.kind))],
        blocks,
        acts: acts(e),
    })
}

fn acts(e: &HistoryEvent) -> Vec<Act> {
    let mut out = Vec::new();
    if !e.vuln_id.is_empty() {
        out.push(
            Act::new("Ouvrir la faille", Icon::Findings, Intent::OpenVuln(e.vuln_id.clone()))
                .then("Va aux constats de cette faille."),
        );
    }
    if !e.action_id.is_empty() {
        out.push(
            Act::new("Voir le geste", Icon::Overview, Intent::OpenGesture(e.action_id.clone()))
                .then("Va au plan d'action."),
        );
    }
    out
}

/// « moins d'un jour », « 3 j »
fn open_for(hours: f64) -> String {
    if hours < 24.0 { "moins d'un jour".into() } else { format!("{} j", num::i64_of((hours / 24.0).round())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_cut_at_the_server_hour() {
        // 23:30 UTC le 1er janvier 1970 = 00:30 le 2 à Paris
        let clock = Clock::new(60, 86_400);
        assert_eq!(clock.label("1970-01-01T23:30:00Z"), Some(("Aujourd'hui".into(), "00:30".into())));
        assert_eq!(clock.label("1970-01-01T12:00:00Z"), Some(("Hier".into(), "13:00".into())));
        // Le 16 décembre 2026 est un mercredi
        let old = Clock::new(0, 4_000_000_000);
        assert_eq!(old.label("2026-12-16T08:05:00Z"), Some(("Mer. 16 déc.".into(), "08:05".into())));
        assert_eq!(open_for(5.0), "moins d'un jour");
        assert_eq!(open_for(72.0), "3 j");
    }

    #[test]
    fn noise_is_hidden_but_decisions_stay() {
        use crate::table::query::{Haystack, Query, project};
        let e = |kind: &str, relevance: &str| HistoryEvent {
            kind: kind.into(),
            relevance: relevance.into(),
            at: "2026-12-16T08:00:00Z".into(),
            ..Default::default()
        };
        let history = History {
            events: vec![e("new", "unused"), e("triage", "unused"), e("fixed", "relevant")],
            ..Default::default()
        };
        let j = Journal { history: &history, clock: Clock::new(0, 0) };
        let p = presets().swap_remove(1);
        let q = Query { filter: p.filter, ..Default::default() };
        assert_eq!(project(&j, &SCHEMA, &q, &mut Haystack::default(), 0), [2]);
        let all = presets().swap_remove(3);
        let q = Query { filter: all.filter, ..Default::default() };
        assert_eq!(project(&j, &SCHEMA, &q, &mut Haystack::default(), 0), [1]);
    }
}
