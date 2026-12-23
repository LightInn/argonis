//! Le moteur de tableau, sans egui : ce qu'est une colonne, une cellule, un filtre, un tri.
//!
//! Chaque vue de l'application est une source de lignes (`Rows`) décrite par un schéma ; la
//! grille, la barre de filtres et le panneau de détail ne connaissent que cela. Les appels sont
//! dynamiques : une seule copie du moteur et de la grille dans le binaire.

pub mod filter;
pub mod layout;
pub mod query;

use std::borrow::Cow;
use std::hash::{Hash as _, Hasher as _};

/// La nature d'un champ : elle décide des opérateurs proposés et de l'éditeur de valeur
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    Number,
    Date,
    Bool,
    /// Une valeur parmi une liste connue, de la plus importante à la moins importante
    Choice,
}

/// Un champ filtrable et triable. Une colonne en montre un ; certains ne servent qu'à filtrer.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    /// Identifiant stable (enregistré dans les presets)
    pub id: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    /// (code, libellé) pour `Kind::Choice`
    pub choices: &'static [(&'static str, &'static str)],
}

impl Field {
    pub const fn new(id: &'static str, label: &'static str, kind: Kind) -> Self {
        Self { id, label, kind, choices: &[] }
    }

    pub const fn choice(
        id: &'static str,
        label: &'static str,
        choices: &'static [(&'static str, &'static str)],
    ) -> Self {
        Self { id, label, kind: Kind::Choice, choices }
    }

    /// Le libellé d'un code de choix ; le code lui-même s'il est inconnu
    pub fn choice_label<'a>(&self, code: &'a str) -> &'a str {
        self.choices.iter().find(|(c, _)| *c == code).map_or(code, |(_, l)| l)
    }
}

/// La valeur d'un champ, pour filtrer, chercher et trier
#[derive(Clone, Debug, PartialEq)]
pub enum Value<'a> {
    Empty,
    /// Un texte, ou le code d'un choix
    Text(Cow<'a, str>),
    Number(f64),
    /// Secondes depuis 1970
    Date(i64),
    Bool(bool),
}

impl<'a> Value<'a> {
    /// Un texte ; `Empty` s'il est vide
    pub fn text(s: impl Into<Cow<'a, str>>) -> Self {
        let s = s.into();
        if s.is_empty() { Self::Empty } else { Self::Text(s) }
    }
}

/// Le sens d'une couleur ; l'interface choisit la teinte
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Neutral,
    Muted,
    Danger,
    High,
    Warn,
    Ok,
    Accent,
}

/// Ce que montre une cellule
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cell<'a> {
    Empty,
    Text(Cow<'a, str>, Tone),
    /// Une ligne principale et une ligne discrète dessous (teintée par `Tone`)
    Lines(Cow<'a, str>, Cow<'a, str>, Tone),
    /// Un identifiant, une version
    Mono(Cow<'a, str>, Tone),
    /// Une note de 0 à 100
    Score(u32, Tone),
    /// Une pastille
    Badge(Cow<'a, str>, Tone),
    /// Un point d'état et son libellé
    Dot(Cow<'a, str>, Tone),
    /// De petites marques (KEV, EXPO…)
    Marks(Vec<(&'static str, Tone)>),
}

/// La forme d'une colonne : son squelette a exactement celle de ses cellules
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    Text,
    Lines,
    Mono,
    Score,
    Badge,
    Dot,
    Marks,
}

/// Une colonne : le champ qu'elle montre et sa place
#[derive(Clone, Copy, Debug)]
pub struct Column {
    /// Rang du champ dans `Schema::fields`
    pub field: usize,
    pub width: f32,
    /// Part de la place restante (0 : largeur fixe)
    pub flex: f32,
    pub shape: Shape,
    /// Masquée tant que la personne ne l'affiche pas
    pub hidden: bool,
}

impl Column {
    pub const fn new(field: usize, width: f32, shape: Shape) -> Self {
        Self { field, width, flex: 0.0, shape, hidden: false }
    }

    pub const fn flex(self, flex: f32) -> Self {
        Self { flex, ..self }
    }

    pub const fn hidden(self) -> Self {
        Self { hidden: true, ..self }
    }
}

/// La description d'un tableau
#[derive(Clone, Copy, Debug)]
pub struct Schema {
    /// Clé des préférences (presets, colonnes)
    pub id: &'static str,
    pub fields: &'static [Field],
    pub columns: &'static [Column],
    pub row_height: f32,
    /// Les lignes se cochent pour agir à plusieurs ; sinon un clic n'a qu'un effet : ouvrir
    pub selectable: bool,
}

impl Schema {
    pub fn field(&self, id: &str) -> Option<usize> {
        self.fields.iter().position(|f| f.id == id)
    }
}

/// Une source de lignes
pub trait Rows {
    fn len(&self) -> usize;
    fn value(&self, row: usize, field: usize) -> Value<'_>;
    fn cell(&self, row: usize, field: usize) -> Cell<'_>;
    /// Identité stable d'une ligne : la sélection et le curseur survivent à une actualisation
    fn key(&self, row: usize) -> u64;
}

/// Une identité tirée de textes stables
pub fn key_of(parts: &[&str]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}
