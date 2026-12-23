//! « Comment se comporte ce poste ? » : un réglage par ligne, les serveurs appairés compris.
//! Toutes les lignes se comportent de même : la valeur dit l'état actuel, un clic (ou Entrée)
//! ouvre à droite de quoi le changer, sans rien changer par lui-même.

use std::borrow::Cow;

use super::{Act, Block, Detail};
use crate::common::settings::Refresh;
use crate::table::filter::{Group, Op, Rule};
use crate::table::layout::Preset;
use crate::table::{Cell, Column, Field, Kind, Rows, Schema, Shape, Tone, Value, key_of};

const GROUPS: &[(&str, &str)] = &[
    ("servers", "Serveurs"),
    ("display", "Affichage"),
    ("data", "Données"),
    ("app", "Application"),
    ("about", "À propos"),
];

const GROUP: usize = 0;
const NAME: usize = 1;
const HINT: usize = 2;
const STATE: usize = 3;

pub static SCHEMA: Schema = Schema {
    id: "settings",
    fields: &[
        Field::choice("group", "Rubrique", GROUPS),
        Field::new("name", "Réglage", Kind::Text),
        Field::new("hint", "Effet", Kind::Text),
        Field::new("value", "Valeur", Kind::Text),
    ],
    columns: &[
        Column::new(GROUP, 120.0, Shape::Text),
        Column::new(NAME, 280.0, Shape::Lines).flex(3.0),
        Column::new(STATE, 220.0, Shape::Text).flex(1.0),
    ],
    row_height: 52.0,
    selectable: false,
};

pub fn presets() -> Vec<Preset> {
    let group = |code: &str| Group::all(vec![Rule::new("group", Op::Is, &[code])]);
    vec![
        Preset::new("Tout", Group::default(), Vec::new()),
        Preset::new("Serveurs", group("servers"), Vec::new()),
        Preset::new("Affichage", group("display"), Vec::new()),
        Preset::new("Application", group("app"), Vec::new()),
    ]
}

/// Ce que change un bouton du panneau
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    ReduceMotion(bool),
    Notifications(bool),
    AutoUpdate(bool),
    Refresh(Refresh),
    CheckUpdate,
    InstallUpdate,
    Install,
    Mcp(bool),
}

#[derive(Debug)]
pub struct SettingRow {
    pub id: String,
    /// Code de `GROUPS`
    pub group: &'static str,
    pub name: String,
    pub hint: String,
    /// L'état actuel, et sa teinte
    pub state: (String, Tone),
    pub acts: Vec<Act>,
}

pub struct SettingRows(pub Vec<SettingRow>);

impl Rows for SettingRows {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn value(&self, row: usize, field: usize) -> Value<'_> {
        let Some(s) = self.0.get(row) else { return Value::Empty };
        match field {
            GROUP => Value::text(s.group),
            NAME => Value::text(s.name.as_str()),
            HINT => Value::text(s.hint.as_str()),
            STATE => Value::text(s.state.0.as_str()),
            _ => Value::Empty,
        }
    }

    fn cell(&self, row: usize, field: usize) -> Cell<'_> {
        let Some(s) = self.0.get(row) else { return Cell::Empty };
        match field {
            GROUP => {
                Cell::Text(Cow::Borrowed(SCHEMA.fields.get(GROUP).map_or("", |f| f.choice_label(s.group))), Tone::Muted)
            }
            NAME => Cell::Lines(Cow::Borrowed(&s.name), Cow::Borrowed(&s.hint), Tone::Muted),
            STATE => Cell::Text(Cow::Borrowed(&s.state.0), s.state.1),
            _ => Cell::Empty,
        }
    }

    fn key(&self, row: usize) -> u64 {
        self.0.get(row).map_or(0, |s| key_of(&[&s.id]))
    }
}

pub fn detail(rows: &SettingRows, row: usize) -> Option<Detail> {
    let s = rows.0.get(row)?;
    let (state, tone) = &s.state;
    let mut blocks =
        vec![Block::Facts(vec![("Actuellement", state.clone(), *tone)]), Block::Text(s.hint.clone(), Tone::Neutral)];
    if s.acts.is_empty() {
        blocks.push(Block::Text("Rien à changer ici pour l'instant.".into(), Tone::Muted));
    }
    Some(Detail {
        title: s.name.clone(),
        subtitle: SCHEMA.fields.get(GROUP)?.choice_label(s.group).to_owned(),
        badges: Vec::new(),
        blocks,
        acts: s.acts.clone(),
    })
}
