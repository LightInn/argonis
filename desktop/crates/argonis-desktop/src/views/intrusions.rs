//! « Se passe-t-il quelque chose d'anormal ? » : les signaux, puis les éléments des références à
//! relire. Une machine n'est dite propre que si son dernier passage est complet, récent et sans
//! contrôle impossible. Valider une référence est un geste d'humain : ce qu'il valide est sous les
//! yeux.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::time::SystemTime;

use argonis_client::model::{IntrusionEntry, IntrusionLot, IntrusionNode, IntrusionReport, IntrusionSignal};

use super::{Act, Block, Detail, Facet, Intent, Validation};
use crate::app::need::plural;
use crate::common::{intrusion, time};
use crate::table::filter::{Group, Op, Rule};
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::table::{Cell, Column, Field, Kind, Rows, Schema, Shape, Tone, Value, key_of};
use crate::ui::icons::Icon;

const SEVERITY: &[(&str, &str)] =
    &[("critique", "Critique"), ("haute", "Haute"), ("moyenne", "Moyenne"), ("basse", "Basse")];
const NATURE: &[(&str, &str)] = &[("signal", "Signal"), ("review", "À relire"), ("expected", "Attendu")];
const STATUS: &[(&str, &str)] = &[
    ("open", "À traiter"),
    ("in_progress", "En cours"),
    ("accepted", "Risque accepté"),
    ("false_positive", "Faux positif"),
    ("closed", "Clos"),
    ("pending", "En attente"),
];

const SEV: usize = 0;
const TITLE: usize = 1;
const NODE: usize = 2;
const CHECK: usize = 3;
const NATURE_F: usize = 4;
const STATE: usize = 5;
const SINCE: usize = 6;
const PROGRAM: usize = 7;
const LOT: usize = 8;

pub static SCHEMA: Schema = Schema {
    id: "intrusions",
    fields: &[
        Field::choice("severity", "Gravité", SEVERITY),
        Field::new("title", "Quoi", Kind::Text),
        Field::new("node", "Machine", Kind::Text),
        Field::new("check", "Contrôle", Kind::Text),
        Field::choice("nature", "Nature", NATURE),
        Field::choice("status", "Suivi", STATUS),
        Field::new("first_seen", "Vu", Kind::Date),
        Field::new("program", "Programme", Kind::Text),
        Field::new("lot", "Lot", Kind::Text),
    ],
    columns: &[
        Column::new(SEV, 100.0, Shape::Badge),
        Column::new(TITLE, 340.0, Shape::Lines).flex(3.0),
        Column::new(NODE, 140.0, Shape::Text).flex(1.0),
        Column::new(CHECK, 130.0, Shape::Mono),
        Column::new(NATURE_F, 100.0, Shape::Text),
        Column::new(STATE, 130.0, Shape::Dot),
        Column::new(SINCE, 100.0, Shape::Text),
        Column::new(PROGRAM, 200.0, Shape::Text).hidden(),
        Column::new(LOT, 160.0, Shape::Text).hidden(),
    ],
    row_height: 52.0,
    selectable: true,
};

pub fn presets() -> Vec<Preset> {
    let of = |name: &str, rules: Vec<Rule>| Preset::new(name, Group::all(rules), vec![SortKey::desc("severity")]);
    vec![
        of(
            "À traiter",
            vec![Rule::new("nature", Op::Is, &["signal"]), Rule::new("status", Op::Is, &["open", "in_progress"])],
        ),
        of("À relire", vec![Rule::new("nature", Op::Is, &["review", "expected"])]),
        of("Signaux", vec![Rule::new("nature", Op::Is, &["signal"])]),
        of("Tout", Vec::new()),
    ]
}

/// Une ligne : un signal, ou un élément d'une référence à relire
#[derive(Clone, Copy)]
pub enum Line<'a> {
    Signal(&'a IntrusionSignal),
    Entry(&'a IntrusionNode, &'a IntrusionEntry),
}

pub struct Intrusions<'a> {
    lines: Vec<Line<'a>>,
}

/// La référence de cette machine attend-elle une relecture ?
const fn pending(n: &IntrusionNode) -> bool {
    !n.validated && n.baseline
}

impl<'a> Intrusions<'a> {
    pub fn new(report: &'a IntrusionReport) -> Self {
        let signals = report.signals.iter().map(Line::Signal);
        let entries = report
            .nodes
            .iter()
            .filter(|n| pending(n))
            .flat_map(|n| n.pending_entries.iter().map(move |e| Line::Entry(n, e)));
        Self { lines: signals.chain(entries).collect() }
    }

    pub fn line(&self, row: usize) -> Option<Line<'a>> {
        self.lines.get(row).copied()
    }
}

fn severity_tone(s: &str) -> Tone {
    match s {
        "critique" => Tone::Danger,
        "haute" => Tone::High,
        "moyenne" => Tone::Warn,
        _ => Tone::Ok,
    }
}

fn change_label(c: &str) -> &'static str {
    match c {
        "rule" => "Règle absolue",
        "added" => "Ajouté",
        "modified" => "Modifié",
        "removed" => "Retiré",
        _ => "Écart",
    }
}

fn signal_status(g: &IntrusionSignal) -> &str {
    match g.status.as_str() {
        _ if g.closed => "closed",
        "" => "open",
        s => s,
    }
}

const fn nature(e: &IntrusionEntry) -> &'static str {
    if e.expected { "expected" } else { "review" }
}

/// La ligne sous le titre d'un élément : pourquoi il est là, sinon son fichier
fn entry_sub(e: &IntrusionEntry) -> &str {
    if e.reason.is_empty() { &e.path } else { &e.reason }
}

impl Rows for Intrusions<'_> {
    fn len(&self) -> usize {
        self.lines.len()
    }

    fn value(&self, row: usize, field: usize) -> Value<'_> {
        match self.lines.get(row) {
            Some(Line::Signal(g)) => signal_value(g, field),
            Some(Line::Entry(n, e)) => entry_value(n, e, field),
            None => Value::Empty,
        }
    }

    fn cell(&self, row: usize, field: usize) -> Cell<'_> {
        match field {
            SEV => match self.lines.get(row) {
                Some(Line::Signal(g)) => Cell::Badge(
                    Cow::Borrowed(SCHEMA.fields.get(SEV).map_or("", |s| s.choice_label(&g.severity))),
                    severity_tone(&g.severity),
                ),
                Some(Line::Entry(..)) | None => Cell::Empty,
            },
            TITLE => match self.lines.get(row) {
                Some(Line::Signal(g)) => Cell::Lines(Cow::Borrowed(&g.title), Cow::Borrowed(&g.detail), Tone::Muted),
                Some(Line::Entry(_, e)) => {
                    Cell::Lines(Cow::Borrowed(&e.title), Cow::Borrowed(entry_sub(e)), Tone::Muted)
                }
                None => Cell::Empty,
            },
            STATE => match self.value(row, STATE) {
                Value::Text(code) => Cell::Dot(
                    Cow::Borrowed(STATUS.iter().find(|(c, _)| *c == code).map_or("", |(_, l)| l)),
                    if code == "open" { Tone::High } else { Tone::Muted },
                ),
                Value::Empty | Value::Number(_) | Value::Date(_) | Value::Bool(_) => Cell::Empty,
            },
            NATURE_F => match self.value(row, NATURE_F) {
                Value::Text(code) => Cell::Text(
                    Cow::Borrowed(NATURE.iter().find(|(c, _)| *c == code).map_or("", |(_, l)| l)),
                    Tone::Muted,
                ),
                Value::Empty | Value::Number(_) | Value::Date(_) | Value::Bool(_) => Cell::Empty,
            },
            SINCE => match self.lines.get(row) {
                Some(Line::Signal(g)) => Cell::Text(Cow::Owned(time::ago(&g.first_seen)), Tone::Muted),
                Some(Line::Entry(..)) | None => Cell::Empty,
            },
            CHECK => match self.value(row, CHECK) {
                Value::Text(t) => Cell::Mono(t, Tone::Muted),
                Value::Empty | Value::Number(_) | Value::Date(_) | Value::Bool(_) => Cell::Empty,
            },
            _ => match self.value(row, field) {
                Value::Text(t) => Cell::Text(t, Tone::Neutral),
                Value::Empty | Value::Number(_) | Value::Date(_) | Value::Bool(_) => Cell::Empty,
            },
        }
    }

    fn key(&self, row: usize) -> u64 {
        match self.lines.get(row) {
            Some(Line::Signal(g)) => key_of(&["signal", &g.node, &g.key]) ^ g.id.unsigned_abs(),
            Some(Line::Entry(n, e)) => key_of(&["entry", &n.node, &e.key]),
            None => 0,
        }
    }
}

fn signal_value(g: &IntrusionSignal, field: usize) -> Value<'_> {
    match field {
        SEV => Value::text(g.severity.as_str()),
        TITLE => Value::text(format!("{} {}", g.title, g.detail)),
        NODE => Value::text(g.node.as_str()),
        CHECK => Value::text(g.check.as_str()),
        NATURE_F => Value::text("signal"),
        STATE => Value::text(signal_status(g)),
        SINCE => time::secs(&g.first_seen).map_or(Value::Empty, Value::Date),
        PROGRAM => Value::text(g.program.as_str()),
        _ => Value::Empty,
    }
}

fn entry_value<'a>(n: &'a IntrusionNode, e: &'a IntrusionEntry, field: usize) -> Value<'a> {
    match field {
        TITLE => Value::text(format!("{} {}", e.title, entry_sub(e))),
        NODE => Value::text(n.node.as_str()),
        CHECK => Value::text(e.check.as_str()),
        NATURE_F => Value::text(nature(e)),
        STATE => Value::text("pending"),
        PROGRAM => Value::text(e.program.as_str()),
        LOT => Value::text(n.pending_lots.iter().find(|l| l.id == e.lot).map_or("", |l| l.title.as_str())),
        _ => Value::Empty,
    }
}

pub fn detail(rows: &Intrusions<'_>, row: usize) -> Option<Detail> {
    match rows.line(row)? {
        Line::Signal(g) => Some(signal_detail(g)),
        Line::Entry(n, e) => Some(entry_detail(n, e)),
    }
}

fn signal_detail(g: &IntrusionSignal) -> Detail {
    let mut facts = vec![
        ("Machine", g.node.clone(), Tone::Neutral),
        ("Contrôle", g.check.clone(), Tone::Neutral),
        ("Écart", change_label(&g.change).to_owned(), Tone::Neutral),
        ("Vu", time::ago(&g.first_seen), Tone::Neutral),
    ];
    if !g.program.trim().is_empty() {
        facts.push(("Programme", g.program.trim().to_owned(), Tone::Warn));
    }
    if !g.status_note.is_empty() {
        facts.push(("Raison", g.status_note.clone(), Tone::Accent));
    }
    let mut blocks = vec![Block::Text(g.detail.clone(), Tone::Neutral), Block::Facts(facts)];
    if let Some(note) = accept_note(&g.change) {
        blocks.push(Block::Text(note.into(), Tone::Muted));
    }
    Detail {
        title: g.title.clone(),
        subtitle: g.node.clone(),
        badges: vec![(
            SCHEMA.fields.get(SEV).map_or("", |s| s.choice_label(&g.severity)).to_owned(),
            severity_tone(&g.severity),
        )],
        blocks,
        acts: if g.closed { Vec::new() } else { signal_acts(g) },
    }
}

/// Ce qu'implique « Accepter le risque » pour un signal de ce genre ; rien pour une règle absolue
fn accept_note(change: &str) -> Option<&'static str> {
    (change != "rule").then_some("Accepter l'intègre à la référence de la machine et clôt le signal.")
}

fn signal_acts(g: &IntrusionSignal) -> Vec<Act> {
    let triage = |status| Intent::Triage { signal: g.id, status };
    let mut out = Vec::new();
    if g.status != "in_progress" {
        out.push(
            Act::new("Je m'en occupe", Icon::Refresh, triage("in_progress")).then("Le signal reste, marqué en cours."),
        );
    }
    out.push(
        Act::new("Accepter le risque", Icon::Shield, triage("accepted"))
            .tone(Tone::Warn)
            .needs_note()
            .then(accept_note(&g.change).unwrap_or("Le signal est rangé, avec votre raison.")),
    );
    out.push(
        Act::new("Faux positif", Icon::Close, triage("false_positive"))
            .needs_note()
            .then("Le signal est rangé, avec votre raison."),
    );
    if g.status != "open" && !g.status.is_empty() {
        out.push(Act::new("Rouvrir", Icon::History, triage("open")).then("Le signal redevient à traiter."));
    }
    out
}

fn entry_detail(n: &IntrusionNode, e: &IntrusionEntry) -> Detail {
    let mut facts = vec![("Machine", n.node.clone(), Tone::Neutral), ("Contrôle", e.check.clone(), Tone::Neutral)];
    for (label, value) in [("Fichier", &e.path), ("Raison", &e.reason), ("Programme", &e.program)] {
        if !value.trim().is_empty() {
            facts.push((label, value.clone(), Tone::Neutral));
        }
    }
    let mut blocks = vec![Block::Facts(facts)];
    if !e.if_not_mine.is_empty() {
        blocks.push(Block::Text(format!("Si ce n'est pas à vous : {}", e.if_not_mine), Tone::Warn));
    }
    let mut acts = Vec::new();
    if let Some(l) = n.pending_lots.iter().find(|l| l.id == e.lot) {
        blocks.push(Block::Heading(l.title.clone()));
        if !l.command.is_empty() {
            blocks.push(Block::Text("Ce que le lot contient, à vérifier sur la machine :".into(), Tone::Muted));
            blocks.push(Block::Command(l.command.clone()));
        }
        if !l.contains.is_empty() {
            blocks.push(Block::Text(l.contains.clone(), Tone::Muted));
        }
        acts.extend(lot_act(n, l));
    }
    // Une liste rangée en lots porte des accès : jamais « tout sauf », chacun se relit
    if n.pending_lots.is_empty() && n.pending_entries.len() > 1 && !n.pending_digest.is_empty() {
        let rest = validate(n, &n.pending_digest, Validation::Except(vec![e.key.clone()]));
        acts.push(
            Act::new("Laisser de côté et valider le reste", Icon::Close, rest)
                .confirm()
                .then("Toute la liste rejoint la référence sauf cet élément, qui attend et signale s'il change."),
        );
    }
    Detail {
        title: e.title.clone(),
        subtitle: format!("{} · à relire", n.node),
        badges: vec![(if e.expected { "Attendu" } else { "À relire" }.to_owned(), Tone::Accent)],
        blocks,
        acts,
    }
}

fn validate(n: &IntrusionNode, digest: &str, what: Validation) -> Intent {
    Intent::Validate { node: n.node.clone(), digest: digest.to_owned(), what }
}

fn lot_act(n: &IntrusionNode, l: &IntrusionLot) -> Option<Act> {
    if l.digest.is_empty() {
        return None;
    }
    let label = match l.count {
        _ if l.single => "C'est à moi".to_owned(),
        0 | 1 => "Valider ce lot".to_owned(),
        c => format!("Valider les {c} du lot"),
    };
    Some(
        Act::new(label, Icon::Check, validate(n, &l.digest, Validation::Lot(l.clone())))
            .tone(Tone::Accent)
            .then("Ce lot rejoint la référence ; le reste attend."),
    )
}

/// Cet élément est-il un accès (clé SSH, sudoers, compte…), qui se valide un par un ?
fn single(n: &IntrusionNode, e: &IntrusionEntry) -> bool {
    n.pending_lots.iter().any(|l| l.single && l.id == e.lot)
}

/// Ce qu'on peut faire d'une sélection : valider exactement ces éléments, ou tout sauf eux. La
/// sélection doit tenir dans une seule machine, et un accès se valide seul.
pub fn selection_acts(rows: &Intrusions<'_>, selected: &[usize]) -> Vec<Act> {
    let mut keys = Vec::new();
    let mut node: Option<&IntrusionNode> = None;
    for &row in selected {
        let Some(Line::Entry(n, e)) = rows.line(row) else { return Vec::new() };
        if node.is_some_and(|m| m.node != n.node) {
            return Vec::new();
        }
        if selected.len() > 1 && single(n, e) {
            return Vec::new();
        }
        node = Some(n);
        keys.push(e.key.clone());
    }
    let Some(n) = node.filter(|n| !n.pending_digest.is_empty()) else { return Vec::new() };
    let count = keys.len();
    let what = plural(count, "élément", "éléments");
    let mut out = vec![
        Act::new(
            format!("Valider ces {count} {what}"),
            Icon::Check,
            validate(n, &n.pending_digest, Validation::Only(keys.clone())),
        )
        .tone(Tone::Accent)
        .confirm()
        .then("Exactement la sélection rejoint la référence ; le reste attend."),
    ];
    if count < n.pending_entries.len() && n.pending_lots.is_empty() {
        let rest = n.pending_entries.len() - count;
        let others = plural(rest, "autre élément", "autres éléments");
        out.push(
            Act::new(
                format!("Valider les {rest} {others}"),
                Icon::Check,
                validate(n, &n.pending_digest, Validation::Except(keys)),
            )
            .confirm()
            .then("La sélection reste en attente et signale si elle change."),
        );
    }
    out
}

/// L'état d'une machine, en une tuile ; sa référence entière se valide d'ici
fn node_facet(n: &IntrusionNode, open: usize, now: SystemTime) -> Facet {
    let unverified = intrusion::unverified(n, now);
    let total = n.pending_entries.len().max(n.pending as usize);
    let (value, tone) = if open > 0 {
        (format!("{open} {}", plural(open, "signal", "signaux")), Tone::Danger)
    } else if unverified.is_some() {
        ("Non vérifiée".to_owned(), Tone::Warn)
    } else if pending(n) {
        (format!("{total} à relire"), Tone::Accent)
    } else {
        ("Propre".to_owned(), Tone::Ok)
    };
    let mut hint = unverified.clone().unwrap_or_else(|| {
        n.last_run.as_ref().map_or_else(String::new, |r| format!("Dernier passage {}", time::ago(&r.at)))
    });
    for (check, why) in &n.unavailable {
        // Écrire dans une `String` ne peut pas échouer
        let _ = write!(hint, "\n{check} indisponible ici : {why}");
    }
    // Une liste avec des accès (clé SSH, sudoers…) ne se valide jamais en entier d'un geste
    let whole = pending(n) && n.pending_lots.is_empty() && !n.pending_digest.is_empty();
    let act = whole.then(|| {
        let complete = if unverified.is_none() { "" } else { " La liste est peut-être incomplète." };
        Act::new(
            format!("J'ai relu : valider les {total}"),
            Icon::Check,
            validate(n, &n.pending_digest, Validation::All),
        )
        .tone(Tone::Accent)
        .confirm()
        .then(format!("Les {total} éléments deviennent la référence de {}.{complete}", n.node))
    });
    let rule = Some(Rule::new("node", Op::Is, &[&n.node]));
    Facet { label: n.node.clone(), value, tone, hint, rule, act, review: None }
}

/// La validation entière d'une machine engage tous ses éléments à relire : ils doivent être vus
fn must_read(mut facet: Facet, rows: &Intrusions<'_>) -> Facet {
    if facet.act.is_none() {
        return facet;
    }
    let of_node = |i: &usize| matches!(rows.line(*i), Some(Line::Entry(n, _)) if n.node == facet.label);
    let keys = (0..rows.len()).filter(of_node).map(|i| rows.key(i)).collect();
    let rules = vec![Rule::new("node", Op::Is, &[&facet.label]), Rule::new("nature", Op::Is, &["review", "expected"])];
    facet.review = Some((keys, Preset::new("", Group::all(rules), vec![SortKey::desc("severity")])));
    facet
}

/// L'empreinte des listes à valider : quand elle change, une sélection faite avant ne vaut plus
pub fn basis(report: &IntrusionReport) -> u64 {
    let mut h = DefaultHasher::new();
    for n in &report.nodes {
        n.node.hash(&mut h);
        n.pending_digest.hash(&mut h);
    }
    h.finish()
}

pub fn facets(report: &IntrusionReport) -> Vec<Facet> {
    let now = SystemTime::now();
    let open = |n: &IntrusionNode| report.signals.iter().filter(|g| !g.closed && g.node == n.node).count();
    let rows = Intrusions::new(report);
    report.nodes.iter().map(|n| must_read(node_facet(n, open(n), now), &rows)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::query::{Haystack, Query, project};

    fn report() -> IntrusionReport {
        let entry = |key: &str, lot: &str| IntrusionEntry { key: key.into(), lot: lot.into(), ..Default::default() };
        let node = IntrusionNode {
            node: "srv".into(),
            baseline: true,
            pending_entries: vec![entry("a", ""), entry("b", ""), entry("c", "")],
            pending_digest: "d".into(),
            ..Default::default()
        };
        let signal = IntrusionSignal { id: 1, node: "srv".into(), severity: "haute".into(), ..Default::default() };
        IntrusionReport { nodes: vec![node], signals: vec![signal] }
    }

    #[test]
    fn a_selection_validates_exactly_or_all_but() {
        let r = report();
        let rows = Intrusions::new(&r);
        assert_eq!(rows.len(), 4);
        assert_eq!(selection_acts(&rows, &[0, 1]).len(), 0, "un signal ne se valide pas");
        let acts = selection_acts(&rows, &[1, 2]);
        let whats: Vec<Validation> = acts
            .into_iter()
            .filter_map(|a| if let Intent::Validate { what, .. } = a.intent { Some(what) } else { None })
            .collect();
        let keys = vec!["a".to_owned(), "b".to_owned()];
        assert_eq!(whats, [Validation::Only(keys.clone()), Validation::Except(keys)]);
    }

    #[test]
    fn access_entries_are_validated_one_by_one() {
        let mut r = report();
        r.nodes[0].pending_lots = vec![IntrusionLot { id: "ssh".into(), single: true, ..Default::default() }];
        r.nodes[0].pending_entries[0].lot = "ssh".into();
        let rows = Intrusions::new(&r);
        assert_eq!(selection_acts(&rows, &[1, 2]).len(), 0);
        let alone = selection_acts(&rows, &[1]);
        assert_eq!(alone.len(), 1, "et jamais « tout sauf » quand la liste porte des accès");
    }

    #[test]
    fn a_reference_with_access_entries_is_never_validated_whole() {
        let mut r = report();
        let whole = |r: &IntrusionReport| facets(r).remove(0).act.is_some();
        assert!(whole(&r));
        r.nodes[0].pending_lots = vec![IntrusionLot { single: true, ..Default::default() }];
        assert!(!whole(&r));
    }

    #[test]
    fn a_whole_validation_names_the_rows_to_read_first() {
        let mut report = report();
        let facet = facets(&report).remove(0);
        let (keys, preset) = facet.review.expect("la validation entière engage des lignes");
        let rows = Intrusions::new(&report);
        let shown = |p: &Preset| {
            let q = Query { filter: p.filter.clone(), ..Default::default() };
            project(&rows, &SCHEMA, &q, &mut Haystack::default(), 0)
        };
        let of = |order: Vec<u32>| order.iter().map(|&r| rows.key(r as usize)).collect::<Vec<_>>();
        // Le preset d'ouverture ne montre que les signaux, aucun des éléments à valider
        assert!(of(shown(&presets().remove(0))).iter().all(|k| !keys.contains(k)));
        let seen = of(shown(&preset));
        assert!(keys.len() == 3 && keys.iter().all(|k| seen.contains(k)));
        // Une liste qui change change l'empreinte : la sélection faite avant ne vaut plus
        let before = basis(&report);
        report.nodes[0].pending_digest = "e".into();
        assert_ne!(basis(&report), before);
    }
}
