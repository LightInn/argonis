//! La disposition des colonnes d'une vue : l'ordre, les largeurs, ce qui est masqué ou épinglé.
//! Les préférences ne gardent que ce que la personne a changé : une colonne ajoutée par une
//! version suivante apparaît à sa place.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::query::SortKey;
use super::{Schema, filter::Group};

/// La plus petite largeur d'une colonne
pub const MIN_WIDTH: f32 = 48.0;
const MAX_WIDTH: f32 = 1200.0;

/// Un filtre et un tri nommés
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preset {
    pub name: String,
    #[serde(default)]
    pub filter: Group,
    #[serde(default)]
    pub sort: Vec<SortKey>,
}

impl Preset {
    pub fn new(name: &str, filter: Group, sort: Vec<SortKey>) -> Self {
        Self { name: name.to_owned(), filter, sort }
    }
}

/// Ce que la personne a choisi pour une vue, gardé dans `settings.json`
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// Identifiants des champs, dans l'ordre voulu
    pub order: Vec<String>,
    /// Largeurs en points
    pub widths: BTreeMap<String, u16>,
    pub hidden: Vec<String>,
    /// Colonnes masquées d'origine que la personne a affichées
    pub shown: Vec<String>,
    pub pinned: Vec<String>,
    /// Presets personnels
    pub presets: Vec<Preset>,
}

/// Une colonne placée
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Placed {
    /// Rang dans `Schema::columns`
    pub column: usize,
    /// Bord gauche, depuis le début de la zone (épinglées) ou de la partie qui défile
    pub x: f32,
    pub width: f32,
    pub pinned: bool,
}

impl Prefs {
    pub fn is_hidden(&self, schema: &Schema, column: usize) -> bool {
        let Some((c, f)) = schema.columns.get(column).and_then(|c| Some((c, schema.fields.get(c.field)?))) else {
            return true;
        };
        let has = |list: &[String]| list.iter().any(|x| x == f.id);
        has(&self.hidden) || (c.hidden && !has(&self.shown))
    }

    pub fn is_pinned(&self, id: &str) -> bool {
        self.pinned.iter().any(|x| x == id)
    }

    pub fn set_hidden(&mut self, id: &str, hidden: bool) {
        self.hidden.retain(|x| x != id);
        self.shown.retain(|x| x != id);
        let list = if hidden { &mut self.hidden } else { &mut self.shown };
        list.push(id.to_owned());
    }

    pub fn toggle_pinned(&mut self, id: &str) {
        if self.is_pinned(id) {
            self.pinned.retain(|x| x != id);
        } else {
            self.pinned.push(id.to_owned());
        }
    }

    pub fn set_width(&mut self, id: &str, width: f32) {
        let w = width.clamp(MIN_WIDTH, MAX_WIDTH).round();
        self.widths.insert(id.to_owned(), u16::try_from(crate::common::num::u32_of(w)).unwrap_or(u16::MAX));
    }

    /// Les rangs des colonnes dans l'ordre voulu, masquées comprises
    pub fn ordered(&self, schema: &Schema) -> Vec<usize> {
        let id = |i: &usize| schema.columns.get(*i).and_then(|c| schema.fields.get(c.field)).map(|f| f.id);
        let all: Vec<usize> = (0..schema.columns.len()).collect();
        let mut out: Vec<usize> =
            self.order.iter().filter_map(|want| all.iter().copied().find(|i| id(i) == Some(want.as_str()))).collect();
        // Les colonnes inconnues des préférences gardent leur voisine d'origine
        for i in all {
            if !out.contains(&i) {
                let at = out.iter().position(|&o| o > i).unwrap_or(out.len());
                out.insert(at, i);
            }
        }
        out
    }

    /// Déplace la colonne `moved` juste avant `before` (None : à la fin)
    pub fn move_before(&mut self, schema: &Schema, moved: usize, before: Option<usize>) {
        if before == Some(moved) {
            return;
        }
        let mut order = self.ordered(schema);
        order.retain(|&i| i != moved);
        let at = before.and_then(|b| order.iter().position(|&i| i == b)).unwrap_or(order.len());
        order.insert(at, moved);
        self.order = order
            .iter()
            .filter_map(|&i| schema.columns.get(i).and_then(|c| schema.fields.get(c.field)))
            .map(|f| f.id.to_owned())
            .collect();
    }

    /// Place les colonnes visibles dans `available` points : les épinglées d'abord, puis les
    /// autres ; la place restante est partagée entre les colonnes souples.
    pub fn place(&self, schema: &Schema, available: f32) -> Vec<Placed> {
        let mut shown: Vec<(usize, bool, f32, f32)> = self
            .ordered(schema)
            .into_iter()
            .filter(|&i| !self.is_hidden(schema, i))
            .filter_map(|i| {
                let c = schema.columns.get(i)?;
                let id = schema.fields.get(c.field)?.id;
                let chosen = self.widths.get(id).map(|&w| f32::from(w));
                // Une largeur choisie à la main ne s'étire plus
                let flex = if chosen.is_some() { 0.0 } else { c.flex };
                Some((i, self.is_pinned(id), chosen.unwrap_or(c.width), flex))
            })
            .collect();
        shown.sort_by_key(|&(_, pinned, ..)| !pinned);
        let used: f32 = shown.iter().map(|&(_, _, w, _)| w).sum();
        let flex: f32 = shown.iter().map(|&(.., f)| f).sum();
        let spare = (available - used).max(0.0);
        let (mut left, mut right) = (0.0, 0.0);
        shown
            .into_iter()
            .map(|(column, pinned, w, f)| {
                let width = if flex > 0.0 { w + spare * f / flex } else { w };
                let x = if pinned { &mut left } else { &mut right };
                let placed = Placed { column, x: *x, width, pinned };
                *x += width;
                placed
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Column, Field, Kind, Shape};
    use super::*;

    const SCHEMA: Schema = Schema {
        id: "t",
        fields: &[Field::new("a", "A", Kind::Text), Field::new("b", "B", Kind::Text), Field::new("c", "C", Kind::Text)],
        columns: &[
            Column::new(0, 100.0, Shape::Text),
            Column::new(1, 100.0, Shape::Text).flex(1.0),
            Column::new(2, 100.0, Shape::Text).hidden(),
        ],
        row_height: 40.0,
        selectable: true,
    };

    fn widths(p: &Prefs, available: f32) -> Vec<(usize, f32, f32)> {
        p.place(&SCHEMA, available).iter().map(|c| (c.column, c.x, c.width)).collect()
    }

    #[test]
    fn flexible_columns_share_the_spare_room() {
        let p = Prefs::default();
        assert_eq!(widths(&p, 500.0), vec![(0, 0.0, 100.0), (1, 100.0, 400.0)]);
        // Trop étroit : les largeurs de base, la grille défile
        assert_eq!(widths(&p, 50.0), vec![(0, 0.0, 100.0), (1, 100.0, 100.0)]);
    }

    #[test]
    fn choices_are_kept() {
        let mut p = Prefs::default();
        p.set_hidden("c", false);
        p.set_width("b", 10.0);
        assert_eq!(widths(&p, 500.0), vec![(0, 0.0, 100.0), (1, 100.0, 48.0), (2, 148.0, 100.0)]);
        p.toggle_pinned("c");
        let placed = p.place(&SCHEMA, 500.0);
        assert!(placed[0].column == 2 && placed[0].pinned && placed[1].x.abs() < f32::EPSILON);
        p.toggle_pinned("c");
        p.set_hidden("a", true);
        assert!(p.is_hidden(&SCHEMA, 0));
    }

    #[test]
    fn columns_reorder_and_new_ones_find_their_place() {
        let mut p = Prefs::default();
        p.move_before(&SCHEMA, 1, Some(0));
        assert_eq!(p.order, ["b", "a", "c"]);
        p.move_before(&SCHEMA, 1, None);
        assert_eq!(p.order, ["a", "c", "b"]);
        p.order = vec!["b".into(), "disparue".into()];
        assert_eq!(p.ordered(&SCHEMA), vec![0, 1, 2]);
    }
}
