//! « Tout est-il surveillé ? » : une ligne par cible (hôte, conteneur, pod) ; les machines du
//! cluster en tuiles au-dessus, une muette s'y voit d'abord.

use std::borrow::Cow;

use argonis_client::model::{Summary, Target};

use super::{Act, Block, Detail, Facet, Intent, findings};
use crate::app::need::plural;
use crate::common::text;
use crate::common::time;
use crate::table::filter::{Group, Op, Rule};
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::table::{Cell, Column, Field, Kind, Rows, Schema, Shape, Tone, Value, key_of};
use crate::ui::icons::Icon;

const KINDS: &[(&str, &str)] = &[("host", "Hôte"), ("container", "Conteneur"), ("pod", "Pod")];

const NAME: usize = 0;
const NODE: usize = 1;
const KIND: usize = 2;
const CRITICAL: usize = 3;
const HIGH: usize = 4;
const TOTAL: usize = 5;
const FIXABLE: usize = 6;
const PACKAGES: usize = 7;
const PORTS: usize = 8;
const PROJECT: usize = 9;
const STATE: usize = 10;
const EXPOSED: usize = 11;
const IMAGE: usize = 12;

pub static SCHEMA: Schema = Schema {
    id: "machines",
    fields: &[
        Field::new("name", "Cible", Kind::Text),
        Field::new("node", "Machine", Kind::Text),
        Field::choice("kind", "Type", KINDS),
        Field::new("critical", "Critiques", Kind::Number),
        Field::new("high", "Élevées", Kind::Number),
        Field::new("total", "Failles", Kind::Number),
        Field::new("fixable", "Corrigeables", Kind::Number),
        Field::new("packages", "Paquets", Kind::Number),
        Field::new("ports", "Ports publiés", Kind::Text),
        Field::new("project", "Projet", Kind::Text),
        Field::new("state", "État", Kind::Text),
        Field::new("exposed", "Exposée", Kind::Bool),
        Field::new("image", "Image", Kind::Text),
    ],
    columns: &[
        Column::new(NAME, 260.0, Shape::Lines).flex(2.0),
        Column::new(NODE, 140.0, Shape::Text).flex(1.0),
        Column::new(KIND, 100.0, Shape::Text),
        Column::new(CRITICAL, 128.0, Shape::Text),
        Column::new(HIGH, 116.0, Shape::Text),
        Column::new(TOTAL, 90.0, Shape::Text),
        Column::new(FIXABLE, 110.0, Shape::Text),
        Column::new(PORTS, 160.0, Shape::Mono).flex(1.0),
        Column::new(PACKAGES, 90.0, Shape::Text).hidden(),
        Column::new(PROJECT, 140.0, Shape::Text).hidden(),
        Column::new(STATE, 100.0, Shape::Text).hidden(),
    ],
    row_height: 52.0,
    selectable: true,
};

pub fn presets() -> Vec<Preset> {
    let of = |name: &str, rules: Vec<Rule>| {
        Preset::new(name, Group::all(rules), vec![SortKey::desc("critical"), SortKey::desc("high")])
    };
    vec![
        of("Toutes", Vec::new()),
        of("Exposées", vec![Rule::new("exposed", Op::Is, &["true"])]),
        of("Avec critiques", vec![Rule::new("critical", Op::Gte, &["1"])]),
        of("Hôtes", vec![Rule::new("kind", Op::Is, &["host"])]),
    ]
}

pub struct Machines<'a>(pub &'a Summary);

impl Machines<'_> {
    fn at(&self, row: usize) -> Option<&Target> {
        self.0.targets.get(row)
    }
}

fn kind_label(kind: &str) -> &str {
    KINDS.iter().find(|(c, _)| *c == kind).map_or(kind, |(_, l)| l)
}

/// Un compte, discret quand il est nul
fn count(n: u32, tone: Tone) -> Cell<'static> {
    if n == 0 { Cell::Text(Cow::Borrowed("—"), Tone::Muted) } else { Cell::Text(Cow::Owned(n.to_string()), tone) }
}

impl Rows for Machines<'_> {
    fn len(&self) -> usize {
        self.0.targets.len()
    }

    fn value(&self, row: usize, field: usize) -> Value<'_> {
        let Some(t) = self.at(row) else { return Value::Empty };
        let number = |n: u32| Value::Number(f64::from(n));
        match field {
            NAME => Value::text(t.display_name()),
            NODE => Value::text(t.node.as_str()),
            KIND => Value::text(t.kind.as_str()),
            CRITICAL => number(t.counts.critical),
            HIGH => number(t.counts.high),
            TOTAL => number(t.counts.total()),
            FIXABLE => number(t.counts.fixable),
            PACKAGES => number(t.packages),
            PORTS => Value::text(t.public_ports.join(" ")),
            PROJECT => Value::text(t.project()),
            STATE => Value::text(t.state.as_str()),
            EXPOSED => Value::Bool(!t.public_ports.is_empty()),
            IMAGE => Value::text(t.image.as_str()),
            _ => Value::Empty,
        }
    }

    fn cell(&self, row: usize, field: usize) -> Cell<'_> {
        let Some(t) = self.at(row) else { return Cell::Empty };
        match field {
            NAME => Cell::Lines(Cow::Borrowed(t.display_name()), Cow::Borrowed(&t.image), Tone::Muted),
            NODE => Cell::Text(Cow::Borrowed(&t.node), Tone::Neutral),
            KIND => Cell::Text(Cow::Borrowed(kind_label(&t.kind)), Tone::Muted),
            CRITICAL => count(t.counts.critical, Tone::Danger),
            HIGH => count(t.counts.high, Tone::High),
            TOTAL => count(t.counts.total(), Tone::Neutral),
            FIXABLE => count(t.counts.fixable, Tone::Ok),
            PACKAGES => count(t.packages, Tone::Muted),
            PORTS => Cell::Mono(Cow::Owned(t.public_ports.join(" ")), Tone::High),
            PROJECT => Cell::Text(Cow::Borrowed(t.project()), Tone::Muted),
            STATE => Cell::Text(Cow::Borrowed(&t.state), Tone::Muted),
            _ => Cell::Empty,
        }
    }

    fn key(&self, row: usize) -> u64 {
        self.at(row).map_or(0, |t| key_of(&[&t.node, &t.id]))
    }
}

fn failures(t: &Target) -> Intent {
    let filter = Group::all(findings::on_target(t.display_name(), &t.node));
    Intent::ShowFindings(Preset::new("", filter, vec![SortKey::desc("priority")]))
}

pub fn detail(summary: &Summary, row: usize) -> Option<Detail> {
    let t = summary.targets.get(row)?;
    let mut facts =
        vec![("Machine", t.node.clone(), Tone::Neutral), ("Type", kind_label(&t.kind).to_owned(), Tone::Neutral)];
    for (label, value) in [("Image", t.image.as_str()), ("État", t.state.as_str()), ("Projet", t.project())] {
        if !value.is_empty() {
            facts.push((label, value.to_owned(), Tone::Neutral));
        }
    }
    if !t.public_ports.is_empty() {
        facts.push(("Ports publiés", t.public_ports.join(", "), Tone::High));
    }
    facts.push(("Paquets", t.packages.to_string(), Tone::Neutral));
    let c = &t.counts;
    let mut blocks = vec![
        Block::Facts(facts),
        Block::Heading("Failles".into()),
        Block::Facts(vec![
            ("Critiques", c.critical.to_string(), Tone::Danger),
            ("Élevées", c.high.to_string(), Tone::High),
            ("Moyennes", c.medium.to_string(), Tone::Warn),
            ("Faibles", c.low.to_string(), Tone::Ok),
            ("Corrigeables", c.fixable.to_string(), Tone::Neutral),
        ]),
    ];
    if !t.services.is_empty() {
        blocks.push(Block::Heading("Services".into()));
        blocks.extend(t.services.iter().map(|s| Block::Row {
            title: format!("{} {}", s.label, s.version),
            sub: s.listen.join(", "),
            tone: if s.reach() == "internet" { Tone::High } else { Tone::Muted },
            go: None,
        }));
    }
    let acts = vec![
        Act::new("Ses failles", Icon::Findings, failures(t))
            .then(format!("Ouvre les failles de {}.", t.display_name())),
        Act::new("Copier le nom", Icon::Link, Intent::Copy(text::line(&t.name).into_owned())),
    ];
    Some(Detail { title: t.display_name().to_owned(), subtitle: t.image.clone(), badges: Vec::new(), blocks, acts })
}

/// Les machines du cluster, les muettes d'abord
pub fn facets(summary: &Summary) -> Vec<Facet> {
    let mut nodes: Vec<_> = summary.nodes.iter().filter(|n| !n.revoked).collect();
    nodes.sort_by_key(|n| !n.silent);
    nodes
        .into_iter()
        .map(|n| {
            let (value, tone) = if n.silent {
                ("Muette".to_owned(), Tone::Warn)
            } else {
                (format!("{} {}", n.targets, plural(n.targets as usize, "cible", "cibles")), Tone::Ok)
            };
            let seen = if n.last_seen.is_empty() || n.last_seen.starts_with("0001-") {
                "Aucun inventaire reçu".to_owned()
            } else {
                format!("Dernier inventaire {}", time::ago(&n.last_seen))
            };
            let mut hint = format!("{seen} · Argonis {}", n.version);
            let why = if n.last_error.is_empty() { &n.hint } else { &n.last_error };
            if !why.is_empty() {
                hint.push('\n');
                hint.push_str(why);
            }
            Facet {
                label: n.name.clone(),
                value,
                tone,
                hint,
                rule: Some(Rule::new("node", Op::Is, &[&n.name])),
                act: None,
                review: None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use argonis_client::model::Node;

    #[test]
    fn silent_machines_come_first() {
        let node = |name: &str, silent, revoked| Node { name: name.into(), silent, revoked, ..Default::default() };
        let s = Summary {
            nodes: vec![node("a", false, false), node("b", true, false), node("c", false, true)],
            ..Default::default()
        };
        let names: Vec<String> = facets(&s).into_iter().map(|f| f.label).collect();
        assert_eq!(names, ["b", "a"]);
    }
}
