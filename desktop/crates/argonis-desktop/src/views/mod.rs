//! Les vues : chacune répond à une question, par un tableau de ses données, ses presets et le
//! détail d'une ligne. Rien ici ne dessine : la grille et le panneau lisent ces descriptions.

pub mod actions;
pub mod findings;
pub mod intrusions;
pub mod journal;
pub mod machines;
pub mod settings;
pub mod words;

use crate::table::layout::Preset;
use crate::table::{Schema, Tone};
use crate::ui::icons::Icon;

/// Les vues, dans l'ordre du rail (les touches 1 à 6)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum ViewId {
    #[default]
    Actions,
    Findings,
    Journal,
    Intrusions,
    Machines,
    Settings,
}

impl ViewId {
    pub const ALL: [Self; 6] =
        [Self::Actions, Self::Findings, Self::Journal, Self::Intrusions, Self::Machines, Self::Settings];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Actions => "À faire",
            Self::Findings => "Failles",
            Self::Journal => "Journal",
            Self::Intrusions => "Intrusions",
            Self::Machines => "Machines",
            Self::Settings => "Réglages",
        }
    }

    /// La question à laquelle la vue répond
    pub const fn question(self) -> &'static str {
        match self {
            Self::Actions => "Que faire maintenant ?",
            Self::Findings => "Qu'est-ce qui est vulnérable, et où ?",
            Self::Journal => "Qu'est-ce qui a changé ?",
            Self::Intrusions => "Se passe-t-il quelque chose d'anormal ?",
            Self::Machines => "Tout est-il surveillé ?",
            Self::Settings => "Comment se comporte ce poste ?",
        }
    }

    pub const fn icon(self) -> Icon {
        match self {
            Self::Actions => Icon::Overview,
            Self::Findings => Icon::Findings,
            Self::Journal => Icon::History,
            Self::Intrusions => Icon::Shield,
            Self::Machines => Icon::Server,
            Self::Settings => Icon::Settings,
        }
    }

    pub const fn schema(self) -> &'static Schema {
        match self {
            Self::Actions => &actions::SCHEMA,
            Self::Findings => &findings::SCHEMA,
            Self::Journal => &journal::SCHEMA,
            Self::Intrusions => &intrusions::SCHEMA,
            Self::Machines => &machines::SCHEMA,
            Self::Settings => &settings::SCHEMA,
        }
    }

    /// Les presets fournis ; le premier est celui par lequel la vue s'ouvre
    pub fn presets(self) -> Vec<Preset> {
        match self {
            Self::Actions => actions::presets(),
            Self::Findings => findings::presets(),
            Self::Journal => journal::presets(),
            Self::Intrusions => intrusions::presets(),
            Self::Machines => machines::presets(),
            Self::Settings => settings::presets(),
        }
    }
}

/// Le détail d'une ligne, montré dans le panneau de droite
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Detail {
    pub title: String,
    pub subtitle: String,
    pub badges: Vec<(String, Tone)>,
    pub blocks: Vec<Block>,
    /// Ce qu'on peut faire, l'action principale d'abord
    pub acts: Vec<Act>,
}

#[derive(Debug, PartialEq, Eq)]
#[expect(clippy::large_enum_variant, reason = "quelques blocs par panneau, construits pour la ligne ouverte")]
pub enum Block {
    Heading(String),
    Text(String, Tone),
    /// Des paires « libellé : valeur »
    Facts(Vec<(&'static str, String, Tone)>),
    Steps(Vec<String>),
    /// Une commande à copier, montrée telle qu'elle sera copiée
    Command(String),
    Links(Vec<(String, String)>),
    /// Une sous-ligne, cliquable si elle mène quelque part
    Row {
        title: String,
        sub: String,
        tone: Tone,
        go: Option<Intent>,
    },
    /// La décomposition d'une note : (part, points, maximum)
    Gauge(Vec<(String, u32, u32)>),
}

/// Un bouton, et ce qui se passera si on clique
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Act {
    pub label: String,
    pub consequence: String,
    pub icon: Icon,
    pub tone: Tone,
    pub intent: Intent,
    /// Exige la raison saisie dans le panneau
    pub needs_note: bool,
    /// Se clique deux fois : ce qui ne se défait pas
    pub confirm: bool,
}

impl Act {
    pub fn new(label: impl Into<String>, icon: Icon, intent: Intent) -> Self {
        Self {
            label: label.into(),
            consequence: String::new(),
            icon,
            tone: Tone::Neutral,
            intent,
            needs_note: false,
            confirm: false,
        }
    }

    pub fn then(mut self, consequence: impl Into<String>) -> Self {
        self.consequence = consequence.into();
        self
    }

    pub const fn tone(mut self, tone: Tone) -> Self {
        self.tone = tone;
        self
    }

    pub const fn confirm(mut self) -> Self {
        self.confirm = true;
        self
    }

    pub const fn needs_note(mut self) -> Self {
        self.needs_note = true;
        self
    }
}

/// Ce qu'une validation de référence d'intrusion accepte
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validation {
    /// La liste entière relue
    All,
    /// Un lot
    Lot(argonis_client::model::IntrusionLot),
    /// Exactement ces éléments
    Only(Vec<String>),
    /// Toute la liste sauf ceux-ci
    Except(Vec<String>),
}

/// Ce qu'un clic demande à l'application
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    /// Décider d'un geste entier
    Decide {
        action: String,
        status: &'static str,
        days: u32,
        /// La raison envoyée quand rien n'est saisi
        reason: &'static str,
    },
    /// Décider d'un signal d'intrusion
    Triage {
        signal: i64,
        status: &'static str,
    },
    Validate {
        node: String,
        digest: String,
        what: Validation,
    },
    Copy(String),
    /// Montrer dans la vue courante ce qu'il faut relire avant d'agir
    Review(Preset),
    OpenUrl(String),
    OpenVuln(String),
    /// Aller aux failles avec ce filtre
    ShowFindings(Preset),
    OpenGesture(String),
    Refresh,
    Server(String),
    RenameServer(String),
    ForgetServer(String),
    Pair,
    Setting(settings::Change),
}

/// Une tuile au-dessus du tableau : un chiffre ou un état ; un clic filtre le tableau
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facet {
    pub label: String,
    /// Le chiffre ou le mot mis en avant
    pub value: String,
    pub tone: Tone,
    /// Dit au survol
    pub hint: String,
    /// La règle ajoutée au filtre par un clic
    pub rule: Option<crate::table::filter::Rule>,
    /// Le bouton de la tuile
    pub act: Option<Act>,
    /// Les lignes que ce bouton engage, et le preset qui les montre : il faut les voir d'abord
    pub review: Option<(Vec<u64>, Preset)>,
}

/// Le score de priorité et sa teinte
pub const fn priority_tone(priority: u32) -> Tone {
    match priority {
        70.. => Tone::Danger,
        50..70 => Tone::High,
        30..50 => Tone::Warn,
        _ => Tone::Muted,
    }
}

pub fn severity_tone(severity: &str) -> Tone {
    match severity {
        "CRITICAL" => Tone::Danger,
        "HIGH" => Tone::High,
        "MEDIUM" => Tone::Warn,
        "LOW" => Tone::Ok,
        _ => Tone::Muted,
    }
}

pub const SEVERITY_CHOICES: &[(&str, &str)] =
    &[("CRITICAL", "Critique"), ("HIGH", "Élevée"), ("MEDIUM", "Moyenne"), ("LOW", "Faible"), ("UNKNOWN", "Inconnue")];
