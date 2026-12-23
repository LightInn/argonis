//! Une question posée à un tableau : un filtre, une recherche et un tri. Sa réponse est la liste
//! des rangs à montrer, recalculée seulement quand les données ou la question changent.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use super::filter::{Group, Matcher};
use super::{Kind, Rows, Schema, Value};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SortKey {
    pub field: String,
    #[serde(default)]
    pub desc: bool,
}

impl SortKey {
    pub fn asc(field: &str) -> Self {
        Self { field: field.to_owned(), desc: false }
    }

    pub fn desc(field: &str) -> Self {
        Self { field: field.to_owned(), desc: true }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    pub filter: Group,
    pub search: String,
    pub sort: Vec<SortKey>,
}

impl Query {
    /// Un clic sur un en-tête : croissant, décroissant, puis aucun. `add` : en plus des autres.
    pub fn toggle_sort(&mut self, field: &str, add: bool) {
        let next = match self.sort.iter().find(|k| k.field == field) {
            None => Some(SortKey::asc(field)),
            Some(k) if !k.desc => Some(SortKey::desc(field)),
            Some(_) => None,
        };
        if add {
            match (self.sort.iter().position(|k| k.field == field), next) {
                (Some(i), Some(k)) => {
                    if let Some(slot) = self.sort.get_mut(i) {
                        *slot = k;
                    }
                }
                (Some(i), None) => {
                    self.sort.remove(i);
                }
                (None, Some(k)) => self.sort.push(k),
                (None, None) => {}
            }
        } else {
            self.sort = next.into_iter().collect();
        }
    }

    /// (rang du tri à partir de 1, décroissant) pour ce champ ; None s'il ne trie pas
    pub fn sort_of(&self, field: &str) -> Option<(usize, bool)> {
        self.sort.iter().enumerate().find(|(_, k)| k.field == field).map(|(i, k)| (i + 1, k.desc))
    }
}

/// Minuscules sans accents : « Élevée » se trouve en tapant « elevee »
pub fn fold(s: &str) -> String {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'à' | 'â' | 'ä' => 'a',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            c => c,
        })
        .collect()
}

/// Le texte cherchable de chaque ligne, calculé à la première recherche et gardé tant que les
/// données ne changent pas
#[derive(Default)]
pub struct Haystack(Vec<String>);

impl Haystack {
    pub fn clear(&mut self) {
        self.0 = Vec::new();
    }

    fn fill(&mut self, rows: &dyn Rows, schema: &Schema) {
        if self.0.len() == rows.len() {
            return;
        }
        self.0 = (0..rows.len()).map(|row| searchable(rows, schema, row)).collect();
    }
}

fn searchable(rows: &dyn Rows, schema: &Schema, row: usize) -> String {
    let mut out = String::new();
    for (i, f) in schema.fields.iter().enumerate() {
        let Value::Text(t) = rows.value(row, i) else { continue };
        let shown = if f.kind == Kind::Choice { f.choice_label(&t) } else { &t };
        out.push_str(&fold(shown));
        out.push('\u{1f}');
    }
    out
}

/// Les rangs des lignes qui répondent à la question, dans l'ordre demandé
pub fn project(rows: &dyn Rows, schema: &Schema, q: &Query, hay: &mut Haystack, now: i64) -> Vec<u32> {
    let matcher = Matcher::new(&q.filter, schema.fields, now);
    let terms: Vec<String> = q.search.split_whitespace().map(fold).collect();
    if !terms.is_empty() {
        hay.fill(rows, schema);
    }
    let found =
        |row: usize| terms.is_empty() || hay.0.get(row).is_some_and(|h| terms.iter().all(|t| h.contains(t.as_str())));
    let mut out: Vec<u32> = (0..rows.len())
        .filter(|&row| matcher.matches(&|f| rows.value(row, f)) && found(row))
        .filter_map(|row| u32::try_from(row).ok())
        .collect();
    sort(&mut out, rows, schema, &q.sort);
    out
}

/// Une clé de tri lue une fois par ligne
enum Key {
    Missing,
    Number(f64),
    Text(String),
}

fn sort_key(rows: &dyn Rows, schema: &Schema, row: usize, field: usize) -> Key {
    let kind = schema.fields.get(field);
    match rows.value(row, field) {
        Value::Empty => Key::Missing,
        Value::Number(n) => Key::Number(n),
        Value::Date(d) => Key::Number(crate::common::num::f64_of_i64(d)),
        Value::Bool(b) => Key::Number(f64::from(u8::from(b))),
        // Un choix se trie par son rang, le plus important en dernier : « décroissant » le met
        // en tête
        Value::Text(t) => kind.filter(|f| f.kind == Kind::Choice).map_or_else(
            || Key::Text(fold(&t)),
            |f| {
                let rank = f.choices.iter().position(|(c, _)| *c == t);
                rank.map_or(Key::Missing, |i| Key::Number(-crate::common::num::f64_of(i)))
            },
        ),
    }
}

fn compare(a: &Key, b: &Key, desc: bool) -> Ordering {
    let ordered = match (a, b) {
        (Key::Number(x), Key::Number(y)) => x.total_cmp(y),
        (Key::Text(x), Key::Text(y)) => x.cmp(y),
        (Key::Number(_), Key::Text(_)) => Ordering::Less,
        (Key::Text(_), Key::Number(_)) => Ordering::Greater,
        // Ce qui manque va à la fin, quel que soit le sens
        (Key::Missing, Key::Missing) => return Ordering::Equal,
        (Key::Missing, _) => return Ordering::Greater,
        (_, Key::Missing) => return Ordering::Less,
    };
    if desc { ordered.reverse() } else { ordered }
}

/// Trie en gardant l'ordre du serveur entre égaux
fn sort(out: &mut Vec<u32>, rows: &dyn Rows, schema: &Schema, keys: &[SortKey]) {
    let keys: Vec<(usize, bool)> = keys.iter().filter_map(|k| Some((schema.field(&k.field)?, k.desc))).collect();
    if keys.is_empty() {
        return;
    }
    let mut decorated: Vec<(u32, Vec<Key>)> = out
        .iter()
        .map(|&row| (row, keys.iter().map(|&(f, _)| sort_key(rows, schema, row as usize, f)).collect()))
        .collect();
    decorated.sort_by(|(_, a), (_, b)| {
        a.iter()
            .zip(b)
            .zip(&keys)
            .map(|((x, y), &(_, desc))| compare(x, y, desc))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal)
    });
    *out = decorated.into_iter().map(|(row, _)| row).collect();
}

#[cfg(test)]
mod tests {
    use super::super::filter::{Op, Rule};
    use super::super::{Cell, Field};
    use super::*;

    const SCHEMA: Schema = Schema {
        id: "test",
        fields: &[
            Field::new("name", "Nom", Kind::Text),
            Field::new("score", "Note", Kind::Number),
            Field::choice("severity", "Gravité", &[("CRITICAL", "Critique"), ("LOW", "Faible")]),
        ],
        columns: &[],
        row_height: 40.0,
        selectable: true,
    };

    struct Data(Vec<(&'static str, f64, &'static str)>);

    impl Rows for Data {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn value(&self, row: usize, field: usize) -> Value<'_> {
            let r = self.0[row];
            match field {
                0 => Value::text(r.0),
                1 if r.1 < 0.0 => Value::Empty,
                1 => Value::Number(r.1),
                _ => Value::text(r.2),
            }
        }
        fn cell(&self, _: usize, _: usize) -> Cell<'_> {
            Cell::Empty
        }
        fn key(&self, row: usize) -> u64 {
            row as u64
        }
    }

    fn data() -> Data {
        Data(vec![("openssl", 9.0, "LOW"), ("Éclair", -1.0, "CRITICAL"), ("curl", 9.0, "LOW"), ("zlib", 3.0, "")])
    }

    fn run(q: &Query) -> Vec<u32> {
        project(&data(), &SCHEMA, q, &mut Haystack::default(), 0)
    }

    #[test]
    fn an_empty_question_keeps_the_server_order() {
        assert_eq!(run(&Query::default()), vec![0, 1, 2, 3]);
    }

    #[test]
    fn search_takes_every_term_in_any_field() {
        let q = |s: &str| run(&Query { search: s.to_owned(), ..Default::default() });
        assert_eq!(q("eclair"), vec![1]);
        assert_eq!(q("faible curl"), vec![2], "le libellé du choix se cherche aussi");
        assert_eq!(q("faible eclair"), Vec::<u32>::new());
    }

    #[test]
    fn sorting_keeps_ties_in_order_and_missing_last() {
        let by = |k: SortKey| run(&Query { sort: vec![k], ..Default::default() });
        assert_eq!(by(SortKey::desc("score")), vec![0, 2, 3, 1]);
        assert_eq!(by(SortKey::asc("score")), vec![3, 0, 2, 1]);
        assert_eq!(by(SortKey::desc("severity")), vec![1, 0, 2, 3], "le plus grave d'abord");
        let two = Query { sort: vec![SortKey::desc("score"), SortKey::asc("name")], ..Default::default() };
        assert_eq!(run(&two), vec![2, 0, 3, 1]);
        let filtered = Query {
            filter: Group::all(vec![Rule::new("score", Op::Gte, &["5"])]),
            sort: vec![SortKey::asc("name")],
            ..Default::default()
        };
        assert_eq!(run(&filtered), vec![2, 0]);
    }

    #[test]
    fn a_header_click_cycles_and_shift_adds() {
        let mut q = Query::default();
        q.toggle_sort("a", false);
        assert_eq!(q.sort_of("a"), Some((1, false)));
        q.toggle_sort("a", false);
        assert_eq!(q.sort_of("a"), Some((1, true)));
        q.toggle_sort("b", true);
        assert_eq!(q.sort_of("b"), Some((2, false)));
        q.toggle_sort("a", true);
        assert_eq!(q.sort, vec![SortKey::asc("b")]);
        q.toggle_sort("b", false);
        q.toggle_sort("b", false);
        assert_eq!(q.sort.len(), 0);
    }

    #[test]
    fn twenty_thousand_rows_stay_instant() {
        let big = Data((0..20_000).map(|i| ("openssl", f64::from(i % 100), "LOW")).collect());
        let q = Query {
            filter: Group::all(vec![Rule::new("score", Op::Gte, &["50"])]),
            search: "open".into(),
            sort: vec![SortKey::desc("score")],
        };
        let mut hay = Haystack::default();
        let start = std::time::Instant::now();
        assert_eq!(project(&big, &SCHEMA, &q, &mut hay, 0).len(), 10_000);
        // Large marge : le test tourne aussi sans optimisation
        assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
    }
}
