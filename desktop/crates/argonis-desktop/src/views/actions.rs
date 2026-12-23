//! « Que faire maintenant ? » : un geste par ligne. Les urgents d'abord, puis ce qui est à
//! faire ; les gestes décidés et l'entretien ont leurs presets.

use std::borrow::Cow;

use argonis_client::model::{Action, Plan};

use super::{Act, Block, Detail, Intent, findings, priority_tone, words};
use crate::app::need::plural;
use crate::common::text;
use crate::common::time;
use crate::table::filter::{Group, Op, Rule};
use crate::table::layout::Preset;
use crate::table::query::SortKey;
use crate::table::{Cell, Column, Field, Kind, Rows, Schema, Shape, Tone, Value, key_of};
use crate::ui::icons::Icon;

/// La place d'un geste dans le plan, de la plus pressante à la plus calme
const PARTS: &[(&str, &str)] = &[
    ("ready", "PR prête"),
    ("now", "Maintenant"),
    ("next", "À faire"),
    ("decided", "Décidé"),
    ("upkeep", "Entretien"),
];

const KINDS: &[(&str, &str)] = &[
    ("expose", "Exposition"),
    ("harden", "Protection"),
    ("kernel", "Noyau"),
    ("host", "Paquets"),
    ("service", "Service"),
    ("image", "Image"),
    ("rebuild", "Reconstruction"),
    ("dep", "Dépendance"),
    ("deps", "Dépendances"),
    ("mitigate", "Contournement"),
    ("os_eol", "Système"),
    ("restart", "Redémarrage"),
    ("backup", "Sauvegarde"),
    ("argonis", "Argonis"),
    ("coverage", "Couverture"),
    ("unread", "Non lu"),
    ("version", "Version"),
];

const PRIORITY: usize = 0;
const PART: usize = 1;
const TITLE: usize = 2;
const KIND: usize = 3;
const FIXES: usize = 4;
const EXPLOITED: usize = 5;
const WHERE: usize = 6;
const PROJECT: usize = 7;
const PACKAGE: usize = 8;
const VULNS: usize = 9;

pub static SCHEMA: Schema = Schema {
    id: "actions",
    fields: &[
        Field::new("priority", "Priorité", Kind::Number),
        Field::choice("part", "Statut", PARTS),
        Field::new("title", "Geste", Kind::Text),
        Field::choice("kind", "Nature", KINDS),
        Field::new("fixes", "Corrige", Kind::Number),
        Field::new("exploited", "Exploitées", Kind::Number),
        Field::new("where", "Où", Kind::Text),
        Field::new("project", "Projet", Kind::Text),
        Field::new("package", "Paquet", Kind::Text),
        Field::new("vulns", "Failles", Kind::Text),
    ],
    columns: &[
        Column::new(PRIORITY, 92.0, Shape::Score),
        Column::new(TITLE, 320.0, Shape::Lines).flex(3.0),
        Column::new(PART, 132.0, Shape::Badge),
        Column::new(KIND, 128.0, Shape::Text),
        Column::new(FIXES, 90.0, Shape::Text),
        Column::new(WHERE, 180.0, Shape::Text).flex(1.0),
        Column::new(PROJECT, 140.0, Shape::Text).hidden(),
        Column::new(PACKAGE, 160.0, Shape::Mono).hidden(),
    ],
    row_height: 52.0,
    selectable: true,
};

pub fn presets() -> Vec<Preset> {
    let part = |codes: &[&str]| Group::all(vec![Rule::new("part", Op::Is, codes)]);
    let order = || vec![SortKey::desc("part")];
    vec![
        Preset::new("À faire", part(&["ready", "now", "next"]), order()),
        Preset::new("Urgent", part(&["ready", "now"]), order()),
        Preset::new("PR prêtes", part(&["ready"]), Vec::new()),
        Preset::new("Décidés", part(&["decided"]), Vec::new()),
        Preset::new("Entretien", part(&["upkeep"]), Vec::new()),
        Preset::new("Tout", Group::default(), order()),
    ]
}

/// La part d'un geste (code de `PARTS`)
pub fn part(a: &Action) -> &'static str {
    if a.decided() {
        "decided"
    } else if !a.useful() {
        "upkeep"
    } else if a.ready_to_merge {
        "ready"
    } else if a.is_urgent() {
        "now"
    } else {
        "next"
    }
}

const fn part_tone(part: &str) -> Tone {
    match part.as_bytes() {
        b"ready" => Tone::Ok,
        b"now" => Tone::Danger,
        b"next" => Tone::Warn,
        b"decided" => Tone::Accent,
        _ => Tone::Muted,
    }
}

pub struct Actions<'a>(pub &'a Plan);

impl Actions<'_> {
    fn at(&self, row: usize) -> Option<&Action> {
        self.0.actions.get(row)
    }

    pub fn row_of(&self, id: &str) -> Option<usize> {
        self.0.actions.iter().position(|a| a.id == id)
    }
}

/// « sur blog, boutique », ou les cibles nommées par le titre
fn where_text(a: &Action) -> String {
    words::place(a).unwrap_or_else(|| a.targets.first().map(|t| t.name.clone()).unwrap_or_default())
}

/// La ligne sous le titre : ce que le geste apporte, et ce qui le retient
fn under_title(a: &Action) -> (String, Tone) {
    if let Some(d) = &a.decision {
        return words::decision_note(d);
    }
    let mut text = words::gain(a);
    if a.installs_itself() {
        text.push_str(" · s'installe seul");
    }
    if a.series_change {
        text.push_str(" · changement de série");
    }
    (text, if a.exploited > 0 { Tone::Danger } else { Tone::Muted })
}

impl Rows for Actions<'_> {
    fn len(&self) -> usize {
        self.0.actions.len()
    }

    fn value(&self, row: usize, field: usize) -> Value<'_> {
        let Some(a) = self.at(row) else { return Value::Empty };
        match field {
            PRIORITY => Value::Number(f64::from(a.priority)),
            PART => Value::text(part(a)),
            TITLE => Value::text(a.title.as_str()),
            KIND => Value::text(a.kind.as_str()),
            FIXES => Value::Number(f64::from(a.fixes)),
            EXPLOITED => Value::Number(f64::from(a.exploited)),
            WHERE => Value::text(where_text(a)),
            PROJECT => Value::text(a.project.as_str()),
            PACKAGE => Value::text(a.package.as_str()),
            VULNS => Value::text(a.vulns.join(" ")),
            _ => Value::Empty,
        }
    }

    fn cell(&self, row: usize, field: usize) -> Cell<'_> {
        let Some(a) = self.at(row) else { return Cell::Empty };
        match field {
            PRIORITY => Cell::Score(a.priority, priority_tone(a.priority)),
            PART => {
                let code = part(a);
                Cell::Badge(
                    Cow::Borrowed(SCHEMA.fields.get(PART).map_or("", |f| f.choice_label(code))),
                    part_tone(code),
                )
            }
            TITLE => {
                let (sub, tone) = under_title(a);
                Cell::Lines(Cow::Borrowed(&a.title), Cow::Owned(sub), tone)
            }
            KIND => {
                Cell::Text(Cow::Borrowed(SCHEMA.fields.get(KIND).map_or("", |f| f.choice_label(&a.kind))), Tone::Muted)
            }
            FIXES if a.fixes == 0 => Cell::Text(Cow::Borrowed("—"), Tone::Muted),
            FIXES => Cell::Text(Cow::Owned(a.fixes.to_string()), Tone::Neutral),
            WHERE => Cell::Text(Cow::Owned(where_text(a)), Tone::Neutral),
            PROJECT => Cell::Text(Cow::Borrowed(&a.project), Tone::Muted),
            PACKAGE => Cell::Mono(Cow::Borrowed(&a.package), Tone::Muted),
            _ => Cell::Empty,
        }
    }

    fn key(&self, row: usize) -> u64 {
        self.at(row).map_or(0, |a| key_of(&[&a.id]))
    }
}

/// Le détail d'un geste : comment le faire, ce qu'il corrige, et comment en décider
pub fn detail(plan: &Plan, row: usize) -> Option<Detail> {
    let a = plan.actions.get(row)?;
    let mut blocks = Vec::new();
    head_facts(a, &mut blocks);
    how(a, &mut blocks);
    vulns(a, &mut blocks);
    let code = part(a);
    let mut badges = vec![(SCHEMA.fields.get(PART)?.choice_label(code).to_owned(), part_tone(code))];
    if a.exploited > 0 {
        badges.push((
            format!("{} {}", a.exploited, plural(a.exploited as usize, "exploitée", "exploitées")),
            Tone::Danger,
        ));
    }
    Some(Detail { title: a.title.clone(), subtitle: words::gain(a), badges, blocks, acts: acts(a, plan.decisions()) })
}

fn head_facts(a: &Action, blocks: &mut Vec<Block>) {
    let mut facts = Vec::new();
    if let Some(w) = words::place(a) {
        facts.push(("Où", w, Tone::Neutral));
    }
    if !a.from.is_empty() || !a.to.is_empty() {
        facts.push(("Version", format!("{} → {}", a.from, a.to), Tone::Neutral));
    }
    if let Some(t) = a.auto.as_ref().and_then(words::auto_note) {
        facts.push(("Mises à jour automatiques", format!("en panne, {t}"), Tone::Warn));
    }
    if let Some(t) = a.service.as_ref().and_then(|s| words::service_note(s, a.kind == "expose")) {
        facts.push(("Service", t, Tone::Neutral));
    }
    if a.series_change {
        let next = if a.next_series.is_empty() { String::new() } else { format!(" (dernière : {})", a.next_series) };
        facts.push(("Attention", format!("changement de série, à préparer à part{next}"), Tone::Warn));
    }
    if let Some(d) = &a.decision {
        let (text, tone) = words::decision_note(d);
        facts.push(("Décision", text, tone));
        if !d.decided_at.is_empty() {
            facts.push(("Décidé le", time::date(&d.decided_at), Tone::Muted));
        }
    }
    if !facts.is_empty() {
        blocks.push(Block::Facts(facts));
    }
}

fn how(a: &Action, blocks: &mut Vec<Block>) {
    // Les remarques communes à plusieurs gestes sont dites à part
    let steps: Vec<String> = a.steps.iter().filter(|s| !a.notes.contains(s)).cloned().collect();
    if !steps.is_empty() {
        blocks.push(Block::Heading("Comment faire".into()));
        blocks.push(Block::Steps(steps));
    }
    if !a.command.is_empty() {
        blocks.push(Block::Command(a.command.clone()));
    }
    if !a.verify.is_empty() {
        blocks.push(Block::Heading("Vérifier après coup".into()));
        blocks.push(Block::Command(a.verify.clone()));
    }
    if !a.links.is_empty() {
        blocks.push(Block::Links(a.links.iter().map(|l| (l.label.clone(), l.url.clone())).collect()));
    }
    for n in &a.notes {
        blocks.push(Block::Text(n.clone(), Tone::Muted));
    }
}

/// Les failles que corrige le geste ; un geste de dépendances les range sous leur paquet
fn vulns(a: &Action, blocks: &mut Vec<Block>) {
    let row = |id: &String, sub: String, tone| Block::Row {
        title: id.clone(),
        sub,
        tone,
        go: Some(Intent::OpenVuln(id.clone())),
    };
    if !a.packages.is_empty() {
        blocks.push(Block::Heading("Paquets montés".into()));
        for p in &a.packages {
            let tone = if p.exploited { Tone::Danger } else { Tone::Neutral };
            blocks.push(Block::Text(words::package_line(p), tone));
            blocks.extend(p.vulns.iter().map(|v| row(v, p.name.clone(), tone)));
        }
        return;
    }
    if a.vulns.is_empty() {
        return;
    }
    blocks.push(Block::Heading(format!("Failles corrigées ({})", a.fixes)));
    blocks.extend(a.vulns.iter().map(|v| row(v, String::new(), Tone::Neutral)));
    let more = (a.fixes as usize).saturating_sub(a.vulns.len());
    if more > 0 {
        blocks.push(Block::Text(format!("et {more} autres"), Tone::Muted));
    }
}

const KEPT: &str = "Le geste sort des urgents et des alertes ; il revient de lui-même s'il change.";

/// La raison d'une base sauvegardée hors de la vue d'Argonis, comme le dashboard
pub const ELSEWHERE: &str = "sauvegardée ailleurs";

fn acts(a: &Action, decisions: bool) -> Vec<Act> {
    let mut out = Vec::new();
    // Une commande aux caractères invisibles ne se copie pas : le panneau la montre et le dit
    if !a.command.is_empty() && !text::suspicious(a.command.trim_end()) {
        let copy = Intent::Copy(a.command.trim_end().to_owned());
        out.push(Act::new("Copier la commande", Icon::Command, copy).then("Rien n'est exécuté."));
    }
    if let Some(t) = a.targets.first().filter(|_| a.fixes > 0) {
        let filter = Group::all(findings::on_target(&t.name, &t.node));
        let preset = Preset::new("", filter, vec![SortKey::desc("priority")]);
        out.push(
            Act::new("Ses failles", Icon::Findings, Intent::ShowFindings(preset))
                .then(format!("Ouvre les failles de {}.", t.name)),
        );
    }
    // Un serveur qui ne sait pas décider d'un geste (v0.14 et avant) : rien à proposer
    if decisions {
        out.extend(decision_acts(a));
    }
    out
}

fn decision_acts(a: &Action) -> Vec<Act> {
    let decide = |status, days| Intent::Decide { action: a.id.clone(), status, days, reason: "" };
    let mut out = Vec::new();
    // Une sauvegarde qu'Argonis ne voit pas (instantané de l'hébergeur) se dit d'un clic
    if a.kind == "backup" && a.decision.is_none() {
        let elsewhere = Intent::Decide { action: a.id.clone(), status: "accepted", days: 0, reason: ELSEWHERE };
        out.push(
            Act::new("Sauvegardée ailleurs", Icon::Check, elsewhere)
                .then(format!("Risque accepté, raison « {ELSEWHERE} » (ou celle saisie) : le geste se range.")),
        );
    }
    out.push(Act::new("En cours", Icon::Refresh, decide("in_progress", 0)).then(KEPT));
    for (label, days) in [("Reporter 7 j", 7), ("Reporter 30 j", 30), ("Reporter 90 j", 90)] {
        out.push(Act::new(label, Icon::History, decide("postponed", days)).then(KEPT));
    }
    out.push(
        Act::new("Accepter le risque", Icon::Shield, decide("accepted", 0)).tone(Tone::Warn).needs_note().then(KEPT),
    );
    if a.decision.is_some() {
        out.push(Act::new("Retirer la décision", Icon::Close, decide("open", 0)).then("Le geste redevient à faire."));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::query::{Haystack, Query, project};
    use argonis_client::model::{ActionDecision, ActionTarget};

    fn plan() -> Plan {
        let a = |id: &str, urgent, relevant| Action {
            id: id.into(),
            urgent,
            relevant: Some(relevant),
            targets: vec![ActionTarget { id: "t1".into(), name: "web".into(), ..Default::default() }],
            fixes: 2,
            ..Default::default()
        };
        let decided = Action { decision: Some(ActionDecision::default()), ..a("d", false, 1) };
        Plan {
            actions: vec![a("upkeep", false, 0), a("next", false, 1), a("now", true, 1), decided],
            ..Default::default()
        }
    }

    fn ids(plan: &Plan, preset: usize) -> Vec<String> {
        let p = presets().swap_remove(preset);
        let q = Query { filter: p.filter, sort: p.sort, ..Default::default() };
        let rows = project(&Actions(plan), &SCHEMA, &q, &mut Haystack::default(), 0);
        rows.iter().map(|&i| plan.actions[i as usize].id.clone()).collect()
    }

    #[test]
    fn the_first_preset_shows_what_is_to_do_urgent_first() {
        let plan = plan();
        assert_eq!(ids(&plan, 0), ["now", "next"]);
        assert_eq!(ids(&plan, 1), ["now"]);
        assert_eq!(ids(&plan, 3), ["d"]);
        assert_eq!(ids(&plan, 4), ["upkeep"]);
        assert_eq!(ids(&plan, 5), ["now", "next", "d", "upkeep"]);
    }

    #[test]
    fn decisions_are_offered_only_when_the_server_knows_them() {
        let mut plan = plan();
        let labels = |p: &Plan| detail(p, 1).unwrap().acts.into_iter().map(|a| a.label).collect::<Vec<_>>();
        assert_eq!(labels(&plan), ["Ses failles"]);
        plan.decided = Some(0);
        assert!(labels(&plan).contains(&"Accepter le risque".to_owned()));
        assert!(!labels(&plan).contains(&"Retirer la décision".to_owned()));
    }

    #[test]
    fn a_backup_elsewhere_sends_the_reason_it_announces() {
        let action = Action { id: "backup|x".into(), kind: "backup".into(), ..Default::default() };
        let act = decision_acts(&action).remove(0);
        assert!(matches!(act.intent, Intent::Decide { status: "accepted", reason: ELSEWHERE, .. }));
        assert!(act.consequence.contains(ELSEWHERE) && !act.needs_note);
    }

    #[test]
    fn a_hidden_command_has_no_copy_button() {
        let copies = |command: &str| {
            let action = Action { command: command.into(), ..Default::default() };
            acts(&action, false).into_iter().any(|a| matches!(a.intent, Intent::Copy(_)))
        };
        assert!(copies("apt upgrade\n"));
        assert!(!copies("echo \u{202e}gpj") && !copies("ls\u{1b}[2K\rrm -rf /"));
    }
}
