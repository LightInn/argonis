//! Les filtres : un arbre de règles « champ, opérateur, valeurs » réunies par ET ou par OU.
//!
//! Une règle incomplète (sans valeur) ne filtre pas : on la compose sans que le tableau se vide.
//! Une règle sur un champ inconnu (preset d'une autre version) est ignorée et signalée.

use serde::{Deserialize, Serialize};

use super::query::fold;
use super::{Field, Kind, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// Vaut l'une des valeurs
    Is,
    /// Ne vaut aucune des valeurs
    IsNot,
    Contains,
    NotContains,
    /// Au moins
    Gte,
    /// Au plus
    Lte,
    Between,
    /// Depuis moins de N jours
    Within,
    /// Depuis plus de N jours
    Older,
    Empty,
    NotEmpty,
}

/// Combien de valeurs attend un opérateur
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arity {
    None,
    One,
    Two,
    Many,
}

impl Op {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Is => "est",
            Self::IsNot => "n'est pas",
            Self::Contains => "contient",
            Self::NotContains => "ne contient pas",
            Self::Gte => "au moins",
            Self::Lte => "au plus",
            Self::Between => "entre",
            Self::Within => "depuis moins de",
            Self::Older => "depuis plus de",
            Self::Empty => "est vide",
            Self::NotEmpty => "est renseigné",
        }
    }

    /// Les opérateurs d'une nature de champ, le plus courant d'abord
    pub const fn of(kind: Kind) -> &'static [Self] {
        match kind {
            Kind::Text => &[Self::Contains, Self::NotContains, Self::Is, Self::IsNot, Self::Empty, Self::NotEmpty],
            Kind::Number => &[Self::Gte, Self::Lte, Self::Between, Self::Is, Self::IsNot],
            Kind::Date => &[Self::Within, Self::Older, Self::Empty, Self::NotEmpty],
            Kind::Bool => &[Self::Is],
            Kind::Choice => &[Self::Is, Self::IsNot, Self::Empty, Self::NotEmpty],
        }
    }

    pub const fn arity(self, kind: Kind) -> Arity {
        match self {
            Self::Empty | Self::NotEmpty => Arity::None,
            Self::Between => Arity::Two,
            Self::Is | Self::IsNot => match kind {
                Kind::Choice | Kind::Text => Arity::Many,
                Kind::Number | Kind::Date | Kind::Bool => Arity::One,
            },
            Self::Contains | Self::NotContains | Self::Gte | Self::Lte | Self::Within | Self::Older => Arity::One,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// `Field::id`
    pub field: String,
    pub op: Op,
    #[serde(default)]
    pub values: Vec<String>,
}

impl Rule {
    pub fn new(field: &str, op: Op, values: &[&str]) -> Self {
        Self { field: field.to_owned(), op, values: values.iter().map(|v| (*v).to_owned()).collect() }
    }

    /// Une règle neuve pour ce champ, avec l'opérateur le plus courant
    pub fn blank(field: &Field) -> Self {
        let op = Op::of(field.kind).first().copied().unwrap_or(Op::Is);
        let values = if field.kind == Kind::Bool { vec!["true".to_owned()] } else { Vec::new() };
        Self { field: field.id.to_owned(), op, values }
    }

    /// Change d'opérateur en gardant les valeurs qui ont encore un sens
    pub fn set_op(&mut self, op: Op, kind: Kind) {
        self.op = op;
        match op.arity(kind) {
            Arity::None => self.values.clear(),
            Arity::One => self.values.truncate(1),
            Arity::Two => self.values.truncate(2),
            Arity::Many => {}
        }
    }

    /// A-t-elle tout ce qu'il lui faut pour filtrer ?
    pub fn complete(&self, kind: Kind) -> bool {
        let filled = self.values.iter().filter(|v| !v.trim().is_empty()).count();
        match self.op.arity(kind) {
            Arity::None => true,
            Arity::One | Arity::Many => filled >= 1,
            Arity::Two => filled >= 2,
        }
    }

    /// Les valeurs en clair : « Critique, Élevée », « 30 jours », « 10 et 40 »
    pub fn value_text(&self, field: &Field) -> String {
        let label = |v: &String| match field.kind {
            Kind::Choice => field.choice_label(v).to_owned(),
            Kind::Bool => if v == "true" { "oui" } else { "non" }.to_owned(),
            Kind::Date => format!("{v} j"),
            Kind::Text | Kind::Number => v.clone(),
        };
        match self.op.arity(field.kind) {
            Arity::None => String::new(),
            Arity::Two => self.values.iter().map(label).collect::<Vec<_>>().join(" et "),
            Arity::One => self.values.first().map(label).unwrap_or_default(),
            Arity::Many => match self.values.as_slice() {
                [] => String::new(),
                [a] => label(a),
                [a, b] => format!("{}, {}", label(a), label(b)),
                [a, rest @ ..] => format!("{} +{}", label(a), rest.len()),
            },
        }
    }
}

/// Des nœuds réunis par ET (`any` faux) ou par OU (`any` vrai)
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    #[serde(default)]
    pub any: bool,
    #[serde(default)]
    pub nodes: Vec<Node>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "node", rename_all = "lowercase")]
pub enum Node {
    Rule(Rule),
    Group(Group),
}

impl Group {
    pub fn all(rules: Vec<Rule>) -> Self {
        Self { any: false, nodes: rules.into_iter().map(Node::Rule).collect() }
    }

    pub fn any_of(rules: Vec<Rule>) -> Self {
        Self { any: true, nodes: rules.into_iter().map(Node::Rule).collect() }
    }

    pub const fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Ajoute une règle en ET ; si la racine est un OU, il est d'abord mis entre parenthèses
    pub fn and(&mut self, rule: Rule) {
        if self.any && self.nodes.len() > 1 {
            let inner = std::mem::take(self);
            self.nodes.push(Node::Group(inner));
        }
        self.any = false;
        self.nodes.push(Node::Rule(rule));
    }
}

/// Une règle prête à être évaluée : champ résolu, valeurs lues une fois
enum Test {
    Empty(bool),
    OneOf {
        set: Vec<String>,
        negate: bool,
    },
    Contains {
        needle: String,
        negate: bool,
    },
    Range {
        min: f64,
        max: f64,
    },
    Numbers {
        set: Vec<f64>,
        negate: bool,
    },
    /// Date au plus tôt (`Within`) ou au plus tard (`Older`)
    Since(i64),
    Until(i64),
    Bool(bool),
}

enum Compiled {
    Rule(usize, Test),
    Group(bool, Vec<Self>),
}

/// Un filtre prêt à évaluer
pub struct Matcher(Option<Compiled>);

impl Matcher {
    /// `now` en secondes depuis 1970, pour les âges
    pub fn new(filter: &Group, fields: &[Field], now: i64) -> Self {
        Self(compile_group(filter, fields, now))
    }

    pub fn matches<'a>(&self, value: &dyn Fn(usize) -> Value<'a>) -> bool {
        self.0.as_ref().is_none_or(|c| eval(c, value))
    }
}

fn compile_group(g: &Group, fields: &[Field], now: i64) -> Option<Compiled> {
    let nodes: Vec<Compiled> = g
        .nodes
        .iter()
        .filter_map(|n| match n {
            Node::Rule(r) => compile_rule(r, fields, now),
            Node::Group(g) => compile_group(g, fields, now),
        })
        .collect();
    (!nodes.is_empty()).then_some(Compiled::Group(g.any, nodes))
}

fn compile_rule(r: &Rule, fields: &[Field], now: i64) -> Option<Compiled> {
    let at = fields.iter().position(|f| f.id == r.field)?;
    let kind = fields.get(at)?.kind;
    if !r.complete(kind) {
        return None;
    }
    let filled = || r.values.iter().map(|v| v.trim()).filter(|v| !v.is_empty());
    let numbers = || filled().filter_map(|v| v.replace(',', ".").parse::<f64>().ok());
    let negate = matches!(r.op, Op::IsNot | Op::NotContains);
    let test = match (r.op, kind) {
        (Op::Empty, _) => Test::Empty(true),
        (Op::NotEmpty, _) => Test::Empty(false),
        (Op::Contains | Op::NotContains, _) => Test::Contains { needle: fold(filled().next()?), negate },
        (_, Kind::Bool) => Test::Bool(filled().next()? == "true"),
        (Op::Is | Op::IsNot, Kind::Number) => {
            let set: Vec<f64> = numbers().collect();
            (!set.is_empty()).then_some(Test::Numbers { set, negate })?
        }
        (Op::Is | Op::IsNot, _) => Test::OneOf { set: filled().map(fold).collect(), negate },
        (Op::Gte, _) => Test::Range { min: numbers().next()?, max: f64::INFINITY },
        (Op::Lte, _) => Test::Range { min: f64::NEG_INFINITY, max: numbers().next()? },
        (Op::Between, _) => {
            let mut it = numbers();
            let (a, b) = (it.next()?, it.next()?);
            Test::Range { min: a.min(b), max: a.max(b) }
        }
        (Op::Within | Op::Older, _) => {
            let days: i64 = filled().next()?.parse().ok()?;
            let limit = now.saturating_sub(days.saturating_mul(86_400));
            if r.op == Op::Within { Test::Since(limit) } else { Test::Until(limit) }
        }
    };
    Some(Compiled::Rule(at, test))
}

fn eval<'a>(c: &Compiled, value: &dyn Fn(usize) -> Value<'a>) -> bool {
    match c {
        Compiled::Group(true, nodes) => nodes.iter().any(|n| eval(n, value)),
        Compiled::Group(false, nodes) => nodes.iter().all(|n| eval(n, value)),
        Compiled::Rule(field, test) => test.pass(&value(*field)),
    }
}

impl Test {
    fn pass(&self, v: &Value<'_>) -> bool {
        match self {
            Self::Empty(wanted) => matches!(v, Value::Empty) == *wanted,
            Self::OneOf { set, negate } => {
                let found = matches!(v, Value::Text(t) if set.contains(&fold(t)));
                found != *negate
            }
            Self::Contains { needle, negate } => {
                matches!(v, Value::Text(t) if fold(t).contains(needle.as_str())) != *negate
            }
            Self::Range { min, max } => matches!(v, Value::Number(n) if (*min..=*max).contains(n)),
            Self::Numbers { set, negate } => {
                let found = matches!(v, Value::Number(n) if set.iter().any(|s| (s - n).abs() < 1e-9));
                found != *negate
            }
            Self::Since(t) => matches!(v, Value::Date(d) if d >= t),
            Self::Until(t) => matches!(v, Value::Date(d) if d < t),
            // Un champ booléen absent vaut « non »
            Self::Bool(b) => matches!(v, Value::Bool(true)) == *b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIELDS: [Field; 5] = [
        Field::new("name", "Nom", Kind::Text),
        Field::new("score", "Note", Kind::Number),
        Field::choice("severity", "Gravité", &[("CRITICAL", "Critique"), ("HIGH", "Élevée"), ("LOW", "Faible")]),
        Field::new("kev", "Exploitée", Kind::Bool),
        Field::new("seen", "Vue", Kind::Date),
    ];
    const NOW: i64 = 100 * 86_400;

    fn row(field: usize) -> Value<'static> {
        match field {
            0 => Value::text("Élévation de privilèges"),
            1 => Value::Number(42.0),
            2 => Value::text("HIGH"),
            3 => Value::Bool(false),
            _ => Value::Date(NOW - 10 * 86_400),
        }
    }

    fn pass(g: &Group) -> bool {
        Matcher::new(g, &FIELDS, NOW).matches(&row)
    }

    fn one(field: &str, op: Op, values: &[&str]) -> bool {
        pass(&Group::all(vec![Rule::new(field, op, values)]))
    }

    #[test]
    fn each_operator_reads_its_kind() {
        assert!(one("name", Op::Contains, &["elevation"]), "sans accents ni casse");
        assert!(!one("name", Op::NotContains, &["PRIVIL"]));
        assert!(one("score", Op::Gte, &["42"]) && one("score", Op::Lte, &["42,0"]));
        assert!(one("score", Op::Between, &["50", "40"]), "bornes dans le désordre");
        assert!(!one("score", Op::Is, &["41"]) && one("score", Op::IsNot, &["41"]));
        assert!(one("severity", Op::Is, &["CRITICAL", "HIGH"]));
        assert!(!one("severity", Op::IsNot, &["HIGH"]));
        assert!(one("kev", Op::Is, &["false"]) && !one("kev", Op::Is, &["true"]));
        assert!(one("seen", Op::Within, &["11"]) && !one("seen", Op::Within, &["9"]));
        assert!(one("seen", Op::Older, &["9"]));
        assert!(one("name", Op::NotEmpty, &[]) && !one("name", Op::Empty, &[]));
    }

    #[test]
    fn incomplete_and_unknown_rules_do_not_filter() {
        assert!(one("score", Op::Gte, &[]));
        assert!(one("score", Op::Gte, &["beaucoup"]));
        assert!(one("score", Op::Between, &["1"]));
        assert!(one("severity", Op::Is, &[""]));
        assert!(one("disparu", Op::Is, &["x"]));
    }

    #[test]
    fn groups_compose_with_and_and_or() {
        let kev = Rule::new("kev", Op::Is, &["true"]);
        let high = Rule::new("severity", Op::Is, &["HIGH"]);
        assert!(!pass(&Group::all(vec![kev.clone(), high.clone()])));
        assert!(pass(&Group::any_of(vec![kev.clone(), high.clone()])));
        // (KEV OU élevée) ET note ≥ 40
        let mut g = Group::any_of(vec![kev.clone(), high]);
        g.and(Rule::new("score", Op::Gte, &["40"]));
        assert!(!g.any && g.nodes.len() == 2 && matches!(g.nodes[0], Node::Group(_)));
        assert!(pass(&g));
        g.and(kev);
        assert!(!pass(&g));
    }

    #[test]
    fn a_saved_filter_reads_back() {
        let mut g = Group::any_of(vec![Rule::new("kev", Op::Is, &["true"])]);
        g.nodes.push(Node::Group(Group::all(vec![Rule::new("name", Op::Empty, &[])])));
        let back: Group = serde_json::from_str(&serde_json::to_string(&g).unwrap()).unwrap();
        assert_eq!(back, g);
    }

    #[test]
    fn values_read_like_sentences() {
        let f = &FIELDS[2];
        assert_eq!(Rule::new("severity", Op::Is, &["CRITICAL", "HIGH"]).value_text(f), "Critique, Élevée");
        assert_eq!(Rule::new("severity", Op::Is, &["CRITICAL", "HIGH", "LOW"]).value_text(f), "Critique +2");
        assert_eq!(Rule::new("seen", Op::Within, &["7"]).value_text(&FIELDS[4]), "7 j");
        assert_eq!(Rule::new("kev", Op::Is, &["true"]).value_text(&FIELDS[3]), "oui");
    }
}
