//! « Comment se comporte ce poste ? » : un réglage par ligne, les serveurs appairés compris. Une
//! case se bascule d'un clic sur sa ligne ; le reste s'ouvre à droite, avec ses boutons.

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
const CONTROL: usize = 3;

pub static SCHEMA: Schema = Schema {
    id: "settings",
    fields: &[
        Field::choice("group", "Rubrique", GROUPS),
        Field::new("name", "Réglage", Kind::Text),
        Field::new("hint", "Effet", Kind::Text),
        Field::new("value", "Valeur", Kind::Text),
    ],
    columns: &[
        Column::new(GROUP, 130.0, Shape::Text),
        Column::new(NAME, 320.0, Shape::Lines).flex(3.0),
        Column::new(CONTROL, 240.0, Shape::Text).flex(1.0),
    ],
    row_height: 52.0,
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

/// Ce que change un clic sur un réglage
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

#[derive(Debug, PartialEq, Eq)]
pub enum Control {
    Switch(bool, Change),
    Value(String, Tone),
}

#[derive(Debug)]
pub struct SettingRow {
    pub id: String,
    /// Code de `GROUPS`
    pub group: &'static str,
    pub name: String,
    pub hint: String,
    pub control: Control,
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
            CONTROL => match &s.control {
                Control::Switch(on, _) => Value::text(if *on { "activé" } else { "désactivé" }),
                Control::Value(v, _) => Value::text(v.as_str()),
            },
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
            CONTROL => match &s.control {
                Control::Switch(on, _) => Cell::Switch(*on),
                Control::Value(v, tone) => Cell::Text(Cow::Borrowed(v), *tone),
            },
            _ => Cell::Empty,
        }
    }

    fn key(&self, row: usize) -> u64 {
        self.0.get(row).map_or(0, |s| key_of(&[&s.id]))
    }
}

pub fn detail(rows: &SettingRows, row: usize) -> Option<Detail> {
    let s = rows.0.get(row)?;
    let mut blocks = vec![Block::Text(s.hint.clone(), Tone::Neutral)];
    if let Control::Value(v, tone) = &s.control
        && !v.is_empty()
    {
        blocks.push(Block::Text(v.clone(), *tone));
    }
    Some(Detail {
        title: s.name.clone(),
        subtitle: SCHEMA.fields.get(GROUP)?.choice_label(s.group).to_owned(),
        badges: Vec::new(),
        blocks,
        acts: s.acts.clone(),
    })
}
