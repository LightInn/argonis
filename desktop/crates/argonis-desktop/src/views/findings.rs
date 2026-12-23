//! « Qu'est-ce qui est vulnérable, et où ? » : un constat par ligne (un paquet, une cible, une
//! faille). Tout est chargé, bruit et constats écartés compris ; les presets ne font que filtrer.

use std::borrow::Cow;

use argonis_client::model::{Finding, Vuln, status_label};

use super::{Act, Block, Detail, Intent, SEVERITY_CHOICES, priority_tone, severity_tone};
use crate::common::text;
use crate::common::time;
use crate::table::filter::{Group, Op, Rule};
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::table::{Cell, Column, Field, Kind, Rows, Schema, Shape, Tone, Value, key_of};
use crate::ui::icons::Icon;

const RELEVANCE: &[(&str, &str)] =
    &[("relevant", "Pertinente"), ("unlikely", "Peu probable"), ("unused", "Non exécutée")];
const STATUS: &[(&str, &str)] = &[
    ("open", "À traiter"),
    ("in_progress", "En cours"),
    ("postponed", "Reportée"),
    ("accepted", "Risque accepté"),
    ("false_positive", "Faux positif"),
];
const PRIORITY_LEVEL: &[(&str, &str)] =
    &[("urgent", "Urgente"), ("haute", "Haute"), ("moyenne", "Moyenne"), ("basse", "Basse")];

const PRIORITY: usize = 0;
const SEVERITY: usize = 1;
const VULN: usize = 2;
const PACKAGE: usize = 3;
const FIXED: usize = 4;
const TARGET: usize = 5;
const SEEN: usize = 6;
const MARKS: usize = 7;
const STATE: usize = 8;
const SCORE: usize = 9;
const EPSS: usize = 10;
const RELEVANT: usize = 11;
const PROJECT: usize = 12;
const NODE: usize = 13;
const IMPACT: usize = 14;
const KEV: usize = 15;
const EXPOSED: usize = 16;
const DISMISSED: usize = 17;
const TARGET_ID: usize = 18;
const LEVEL: usize = 19;
const ECOSYSTEM: usize = 20;
const CVES: usize = 21;
const SUMMARY: usize = 22;
const VERSION: usize = 23;

pub static SCHEMA: Schema = Schema {
    id: "findings",
    fields: &[
        Field::new("priority", "Priorité", Kind::Number),
        Field::choice("severity", "Gravité", SEVERITY_CHOICES),
        Field::new("vuln", "Faille", Kind::Text),
        Field::new("package", "Paquet", Kind::Text),
        Field::new("fixed", "Correctif", Kind::Text),
        Field::new("target", "Cible", Kind::Text),
        Field::new("first_seen", "Vue", Kind::Date),
        Field::new("marks", "Marques", Kind::Text),
        Field::choice("status", "Suivi", STATUS),
        Field::new("score", "CVSS", Kind::Number),
        Field::new("epss", "EPSS %", Kind::Number),
        Field::choice("relevance", "Pertinence", RELEVANCE),
        Field::new("project", "Projet", Kind::Text),
        Field::new("node", "Machine", Kind::Text),
        Field::new("impact", "Impact", Kind::Text),
        Field::new("kev", "Exploitée", Kind::Bool),
        Field::new("exposed", "Exposée", Kind::Bool),
        Field::new("dismissed", "Écartée", Kind::Bool),
        Field::new("target_id", "Identifiant de cible", Kind::Text),
        Field::choice("level", "Niveau", PRIORITY_LEVEL),
        Field::new("ecosystem", "Écosystème", Kind::Text),
        Field::new("cves", "CVE", Kind::Text),
        Field::new("summary", "Résumé", Kind::Text),
        Field::new("version", "Version installée", Kind::Text),
    ],
    columns: &[
        Column::new(PRIORITY, 92.0, Shape::Score),
        Column::new(SEVERITY, 100.0, Shape::Badge),
        Column::new(VULN, 220.0, Shape::Lines).flex(3.0),
        Column::new(PACKAGE, 150.0, Shape::Lines).flex(1.0),
        Column::new(FIXED, 100.0, Shape::Mono),
        Column::new(TARGET, 140.0, Shape::Lines).flex(1.0),
        Column::new(MARKS, 130.0, Shape::Marks),
        Column::new(SEEN, 100.0, Shape::Text).hidden(),
        Column::new(STATE, 120.0, Shape::Text).hidden(),
        Column::new(SCORE, 70.0, Shape::Mono).hidden(),
        Column::new(EPSS, 80.0, Shape::Mono).hidden(),
        Column::new(RELEVANT, 120.0, Shape::Text).hidden(),
        Column::new(PROJECT, 130.0, Shape::Text).hidden(),
        Column::new(IMPACT, 110.0, Shape::Text).hidden(),
    ],
    row_height: 52.0,
    selectable: true,
};

pub fn presets() -> Vec<Preset> {
    let relevant = || Rule::new("relevance", Op::Is, &["relevant"]);
    let live = || Rule::new("dismissed", Op::Is, &["false"]);
    let by_priority = || vec![SortKey::desc("priority"), SortKey::desc("severity")];
    let of = |name: &str, rules: Vec<Rule>| Preset::new(name, Group::all(rules), by_priority());
    vec![
        of("Pertinentes", vec![relevant(), live()]),
        of("Urgentes", vec![relevant(), live(), Rule::new("level", Op::Is, &["urgent"])]),
        of("Exploitées", vec![live(), Rule::new("kev", Op::Is, &["true"])]),
        of("Corrigeables", vec![relevant(), live(), Rule::new("fixed", Op::NotEmpty, &[])]),
        of("Nouvelles", vec![relevant(), live(), Rule::new("first_seen", Op::Within, &["7"])]),
        of("Bruit", vec![Rule::new("relevance", Op::Is, &["unlikely", "unused"]), live()]),
        of("Écartées", vec![Rule::new("dismissed", Op::Is, &["true"])]),
        of("Tout", Vec::new()),
    ]
}

/// Les constats reçus : d'abord ceux que le serveur montre, puis, à partir de `dismissed_from`,
/// ceux qu'il écarte (faux positif, risque accepté, report en cours)
#[derive(Debug, Default)]
pub struct Data {
    pub list: Vec<Finding>,
    pub dismissed_from: usize,
    /// Le serveur en a plus que ce qui a été chargé
    pub truncated: bool,
}

fn relevance(f: &Finding) -> &str {
    if f.relevance.is_empty() { "relevant" } else { &f.relevance }
}

fn status(f: &Finding) -> &str {
    if f.status.is_empty() { "open" } else { &f.status }
}

fn target_name(f: &Finding) -> &str {
    if f.coolify_name.is_empty() { &f.target_name } else { &f.coolify_name }
}

fn project(f: &Finding) -> &str {
    if f.project.is_empty() { &f.coolify_project } else { &f.project }
}

fn marks(f: &Finding) -> Vec<(&'static str, Tone)> {
    let mut m = Vec::new();
    if f.kev {
        m.push(("KEV", Tone::Danger));
    }
    if f.ransomware {
        m.push(("RANÇON", Tone::Danger));
    }
    if f.exposed {
        m.push((if f.exposure_unsure { "EXPO ?" } else { "EXPO" }, Tone::High));
    }
    m
}

/// « il y a 3 j », en une cellule
fn ago(s: &str) -> Cow<'static, str> {
    Cow::Owned(time::ago(s))
}

impl Rows for Data {
    fn len(&self) -> usize {
        self.list.len()
    }

    fn value(&self, row: usize, field: usize) -> Value<'_> {
        let Some(f) = self.list.get(row) else { return Value::Empty };
        match field {
            PRIORITY => Value::Number(f64::from(f.priority)),
            SEVERITY => Value::text(f.severity.as_str()),
            VULN => Value::text(f.vuln_id.as_str()),
            PACKAGE => Value::text(f.package_label()),
            FIXED => Value::text(f.fixed.as_str()),
            TARGET => Value::text(target_name(f)),
            SEEN => time::secs(&f.first_seen).map_or(Value::Empty, Value::Date),
            MARKS => Value::text(marks(f).iter().map(|m| m.0).collect::<Vec<_>>().join(" ")),
            STATE => Value::text(status(f)),
            SCORE => Value::Number(f.score),
            EPSS => Value::Number(f.epss * 100.0),
            RELEVANT => Value::text(relevance(f)),
            PROJECT => Value::text(project(f)),
            NODE => Value::text(f.node.as_str()),
            IMPACT => Value::text(f.impact.as_str()),
            KEV => Value::Bool(f.kev),
            EXPOSED => Value::Bool(f.exposed),
            DISMISSED => Value::Bool(row >= self.dismissed_from),
            TARGET_ID => Value::text(f.target_id.as_str()),
            LEVEL => Value::text(f.priority_level.as_str()),
            ECOSYSTEM => Value::text(f.ecosystem.as_str()),
            CVES => Value::text(f.cves.join(" ")),
            SUMMARY => Value::text(f.summary.as_str()),
            VERSION => Value::text(f.version.as_str()),
            _ => Value::Empty,
        }
    }

    fn cell(&self, row: usize, field: usize) -> Cell<'_> {
        let Some(f) = self.list.get(row) else { return Cell::Empty };
        match field {
            PRIORITY => Cell::Score(f.priority, priority_tone(f.priority)),
            SEVERITY => Cell::Badge(
                Cow::Borrowed(SCHEMA.fields.get(SEVERITY).map_or("", |s| s.choice_label(&f.severity))),
                severity_tone(&f.severity),
            ),
            VULN => Cell::Lines(Cow::Borrowed(&f.vuln_id), Cow::Borrowed(&f.summary), Tone::Muted),
            PACKAGE => Cell::Lines(Cow::Borrowed(&f.package), Cow::Borrowed(&f.version), Tone::Muted),
            FIXED if f.fixed.is_empty() => Cell::Text(Cow::Borrowed("aucun"), Tone::Muted),
            FIXED => Cell::Mono(Cow::Borrowed(&f.fixed), Tone::Ok),
            TARGET => Cell::Lines(Cow::Borrowed(target_name(f)), Cow::Borrowed(&f.node), Tone::Muted),
            SEEN => Cell::Text(ago(&f.first_seen), Tone::Muted),
            MARKS => Cell::Marks(marks(f)),
            STATE => Cell::Text(Cow::Borrowed(status_label(&f.status)), Tone::Accent),
            SCORE => Cell::Mono(Cow::Owned(format!("{:.1}", f.score)), Tone::Muted),
            EPSS => Cell::Mono(Cow::Owned(format!("{:.1}", f.epss * 100.0)), Tone::Muted),
            RELEVANT => Cell::Text(
                Cow::Borrowed(SCHEMA.fields.get(RELEVANT).map_or("", |s| s.choice_label(relevance(f)))),
                Tone::Muted,
            ),
            PROJECT => Cell::Text(Cow::Borrowed(project(f)), Tone::Muted),
            IMPACT => Cell::Text(Cow::Borrowed(&f.impact), Tone::Muted),
            _ => Cell::Empty,
        }
    }

    fn key(&self, row: usize) -> u64 {
        self.list.get(row).map_or(0, |f| key_of(&[&f.target_id, &f.vuln_id, &f.package, &f.version]))
    }
}

/// Les parts de la priorité, comme le collecteur la calcule (`priorityExpr` côté serveur) :
/// gravité CVSS × 4, +30 pour KEV, jusqu'à +20 selon EPSS, +10 si exposée, +10 si critique.
pub fn priority_parts(f: &Finding) -> Vec<(String, u32, u32)> {
    let round = |x: f64| crate::common::num::u32_of(crate::common::num::f32_of_f64(x.round()));
    let base = if f.score > 0.0 {
        f.score
    } else {
        match f.severity.as_str() {
            "CRITICAL" => 9.5,
            "HIGH" => 7.5,
            "MEDIUM" => 5.0,
            "LOW" => 2.5,
            _ => 4.0,
        }
    };
    let mut parts = vec![(format!("CVSS {base:.1} × 4"), round(base * 4.0), 40)];
    if f.kev {
        parts.push(("Exploitée (KEV)".into(), 30, 30));
    }
    let epss = 20.0 * (f.epss / 0.5).min(1.0);
    if epss >= 0.5 {
        parts.push((format!("EPSS {:.0} %", f.epss * 100.0), round(epss), 20));
    }
    if f.exposed {
        // Supposée (port publié, aucune adresse publique lue) : le bonus compte, à vérifier
        parts.push((if f.exposure_unsure { "Exposée ?" } else { "Exposée" }.into(), 10, 10));
    }
    if f.criticality == "critique" {
        parts.push(("Cible critique".into(), 10, 10));
    }
    parts
}

/// Le détail d'un constat ; `sheet` est la fiche de la faille quand elle est arrivée
pub fn detail(data: &Data, row: usize, sheet: Option<&Vuln>) -> Option<Detail> {
    let f = data.list.get(row)?;
    let mut blocks = vec![Block::Heading("Pourquoi cette priorité".into()), Block::Gauge(priority_parts(f))];
    blocks.push(Block::Heading("Ici".into()));
    blocks.push(Block::Facts(facts(f)));
    if let Some(v) = sheet.filter(|v| v.id == f.vuln_id) {
        description(v, &mut blocks);
    }
    let mut badges =
        vec![(SCHEMA.fields.get(SEVERITY)?.choice_label(&f.severity).to_owned(), severity_tone(&f.severity))];
    badges.extend(marks(f).into_iter().map(|(m, t)| (m.to_owned(), t)));
    Some(Detail { title: f.vuln_id.clone(), subtitle: f.summary.clone(), badges, blocks, acts: acts(f) })
}

fn facts(f: &Finding) -> Vec<(&'static str, String, Tone)> {
    let mut out = vec![
        ("Paquet", format!("{} {}", f.package_label(), f.version), Tone::Neutral),
        if f.fixed.is_empty() {
            ("Correctif", "aucun publié".to_owned(), Tone::Muted)
        } else {
            ("Corrigé en", f.fixed.clone(), Tone::Ok)
        },
        ("Cible", format!("{} sur {}", target_name(f), f.node), Tone::Neutral),
    ];
    if !project(f).is_empty() {
        out.push(("Projet", project(f).to_owned(), Tone::Neutral));
    }
    out.push(("Vue depuis", format!("{} ({})", time::since(&f.first_seen), time::date(&f.first_seen)), Tone::Neutral));
    let shown = SCHEMA.fields.get(RELEVANT).map_or("", |s| s.choice_label(relevance(f)));
    out.push(("Pertinence", shown.to_owned(), Tone::Neutral));
    if f.criticality == "faible" {
        out.push(("Criticité", "cible déclarée faible : −15".to_owned(), Tone::Muted));
    }
    if status(f) != "open" {
        let mut text = status_label(&f.status).to_owned();
        if !f.status_note.is_empty() {
            text = format!("{text} · {}", f.status_note);
        }
        out.push(("Suivi", text, Tone::Accent));
    }
    out
}

fn description(v: &Vuln, blocks: &mut Vec<Block>) {
    if !v.details.is_empty() {
        blocks.push(Block::Heading("Description".into()));
        blocks.push(Block::Text(v.details.clone(), Tone::Neutral));
    }
    let elsewhere = v.findings.len();
    if elsewhere > 1 {
        blocks.push(Block::Heading(format!("Constats de cette faille ({elsewhere})")));
        blocks.extend(v.findings.iter().take(20).map(|o| Block::Row {
            title: target_name(o).to_owned(),
            sub: format!("{} {}", o.package, o.version),
            tone: priority_tone(o.priority),
            go: None,
        }));
    }
    if !v.references.is_empty() {
        let links = v.references.iter().take(8).map(|u| (u.clone(), u.clone())).collect();
        blocks.push(Block::Heading("Références".into()));
        blocks.push(Block::Links(links));
    }
}

fn acts(f: &Finding) -> Vec<Act> {
    let same = |rules: Vec<Rule>| Preset::new("", Group::all(rules), vec![SortKey::desc("priority")]);
    vec![
        Act::new("Copier l'identifiant", Icon::Link, Intent::Copy(text::line(&f.vuln_id).into_owned())),
        Act::new("Toute la cible", Icon::Server, Intent::ShowFindings(same(on_target(target_name(f), &f.node))))
            .then(format!("Filtre sur les failles de {}.", target_name(f))),
        Act::new("Cette faille partout", Icon::Findings, Intent::ShowFindings(same(vec![of_vuln(&f.vuln_id)])))
            .then("Filtre sur toutes les cibles qu'elle touche."),
    ]
}

/// Les règles qui ne gardent qu'une cible ; la machine départage deux cibles de même nom
pub fn on_target(name: &str, node: &str) -> Vec<Rule> {
    let mut rules = vec![Rule::new("target", Op::Is, &[name])];
    if !node.is_empty() {
        rules.push(Rule::new("node", Op::Is, &[node]));
    }
    rules
}

/// La règle qui ne garde qu'une faille
pub fn of_vuln(id: &str) -> Rule {
    Rule::new("vuln", Op::Is, &[id])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::query::{Haystack, Query, project as answer};

    fn finding(id: &str, relevance: &str, kev: bool) -> Finding {
        Finding {
            vuln_id: id.into(),
            relevance: relevance.into(),
            kev,
            severity: "HIGH".into(),
            priority_level: "haute".into(),
            ..Default::default()
        }
    }

    fn data() -> Data {
        let list = vec![finding("A", "", false), finding("B", "unused", true), finding("C", "relevant", true)];
        Data { list, dismissed_from: 2, truncated: false }
    }

    fn ids(preset: &str) -> Vec<String> {
        let d = data();
        let p = presets().into_iter().find(|p| p.name == preset).unwrap();
        let q = Query { filter: p.filter, sort: p.sort, ..Default::default() };
        let rows = answer(&d, &SCHEMA, &q, &mut Haystack::default(), 0);
        rows.iter().map(|&i| d.list[i as usize].vuln_id.clone()).collect()
    }

    #[test]
    fn presets_say_what_the_server_would() {
        assert_eq!(ids("Pertinentes"), ["A"], "ni bruit ni écartées");
        assert_eq!(ids("Bruit"), ["B"]);
        assert_eq!(ids("Écartées"), ["C"]);
        assert_eq!(ids("Exploitées"), ["B"], "l'exploitée se montre même rangée en bruit");
        assert_eq!(ids("Tout").len(), 3);
    }

    #[test]
    fn the_exposure_share_says_when_it_is_supposed() {
        let labels = |f: &Finding| priority_parts(f).into_iter().map(|p| p.0).collect::<Vec<_>>();
        let mut f = Finding { score: 7.5, exposed: true, ..Finding::default() };
        assert!(labels(&f).contains(&"Exposée".to_owned()));
        f.exposure_unsure = true;
        assert!(labels(&f).contains(&"Exposée ?".to_owned()));
        f.exposed = false;
        assert!(!labels(&f).iter().any(|l| l.starts_with("Exposée")), "pas exposée, pas de part");
    }
}
