//! La vue d'ensemble d'un serveur : ce qu'il y a à faire, pas la liste des failles.
//!
//! Comme l'aperçu du dashboard (`internal/web/templates/index.html`), elle montre le plan
//! d'action du serveur (`GET /api/v1/actions`) : chaque faille corrigeable est rangée sous le
//! geste qui la corrige (mettre à jour l'hôte, une image, une dépendance…).
//!
//! Le titre est l'information de l'écran : combien de gestes urgents, ou qu'il n'y a rien
//! d'urgent, ou rien à faire. Puis les gestes, dans cet ordre : les PR prêtes à fusionner, les
//! urgents (dépliés), les autres gestes utiles (repliés), les gestes décidés (en cours, reportés,
//! risque accepté) et l'entretien à part, repliés : un geste d'entretien ne corrige que du bruit
//! (`relevant` à zéro). Ce qui attend un correctif de l'éditeur tient en une phrase sous le titre.
//! Chaque geste se décide en entier, comme dans le dashboard ; la décision tombe d'elle-même
//! quand il change ou presse davantage.

use argonis_client::model::{Action, ActionAuto, ActionDecision, ActionService, FindingFilter, Node, Plan, Summary};
use eframe::egui;

use super::server;
use crate::app::need::{Need, plural};
use crate::app::{App, GestureDecision, Page};
use crate::common::intrusion::{self, Breach};
use crate::common::time;
use crate::ui::icons::Icon;
use crate::ui::widgets::{self as w, ButtonKind};
use crate::ui::{landscape, theme};

/// Où mène un clic de la vue d'ensemble
enum Go {
    Findings(FindingFilter),
    Vuln(String),
    Server(String),
    /// Décider d'un geste entier
    Decide(GestureDecision),
    /// Le signal d'intrusion qui a pris le titre
    Intrusions,
}

/// Un autre serveur appairé qui demande quelque chose : (identifiant, nom, ce qu'il demande)
type Other = (String, String, Need);

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let Some(id) = server::gate(app, ui) else { return };
    let Some(profile) = app.profile(&id).cloned() else { return };
    let Some(s) = app.view(&id).summary.clone() else { return };
    let now = Now::of(app.view(&id));
    // Un appareil limité à un dossier ne décide de rien : il lit
    let decide = now.plan.as_ref().is_some_and(Plan::decisions) && now.limited.is_none();
    let others = others(app, &id);
    let show_band = app.settings.landscape && !app.settings.sober;
    let mut go: Option<Go> = None;
    let mut retry = false;
    let mut refresh = false;

    w::page(ui, |ui| {
        let mut block = 0;
        let mut next = || {
            block += 1;
            block - 1
        };
        let mut keep = |g: Option<Go>| {
            if g.is_some() {
                go = g;
            }
        };
        let head = Head::of(profile.label(), &s, &now);
        w::enter_block(ui, next(), |ui| {
            let (r, g) = header(ui, &head, &others);
            (refresh, retry) = r;
            keep(g);
        });
        if show_band {
            w::enter_block(ui, next(), |ui| band(ui, &s));
        }
        if now.unsupported {
            w::enter_block(ui, next(), |ui| keep(old_server(ui, &s)));
        } else if let Some(plan) = &now.plan {
            for (i, part) in parts(plan).iter().enumerate() {
                w::enter_block(ui, next(), |ui| keep(section(ui, i, part, decide)));
            }
            w::enter_block(ui, next(), |ui| keep(decided(ui, plan, decide)));
            w::enter_block(ui, next(), |ui| keep(upkeep(ui, plan, decide)));
            w::enter_block(ui, next(), |ui| notes(ui, plan));
            w::enter_block(ui, next(), |ui| keep(foot(ui, &s, plan)));
        }
    });

    if refresh {
        app.refresh(&id);
    }
    if retry {
        app.view(&id).error = None;
        app.connect(&id);
    }
    if let Some(go) = go {
        follow(app, &id, go);
    }
}

/// Les autres serveurs appairés qui demandent quelque chose, les plus pressants d'abord
fn others(app: &mut App, current: &str) -> Vec<Other> {
    let profiles = app.profiles.clone();
    let mut out: Vec<Other> = profiles
        .iter()
        .filter(|p| p.device_id != current)
        .map(|p| (p.device_id.clone(), p.label().to_owned(), Need::of(p, app.view(&p.device_id))))
        .filter(|(_, _, n)| n.asks())
        .collect();
    out.sort_by_key(|(_, _, n)| *n);
    out
}

fn follow(app: &mut App, id: &str, go: Go) {
    match go {
        Go::Findings(f) => app.show_findings(id, f),
        Go::Vuln(vid) => {
            app.show_findings(id, FindingFilter { query: vid.clone(), ..Default::default() });
            app.open_vuln(id, &vid);
        }
        Go::Server(other) => app.select(&other),
        Go::Decide(d) => app.decide_action(id, d),
        Go::Intrusions => app.go(Page::Intrusions),
    }
}

/// Ce que la page lit de la vue du serveur ouvert, le temps d'une image
struct Now {
    busy: bool,
    error: Option<String>,
    plan: Option<Plan>,
    unsupported: bool,
    limited: Option<String>,
    breach: Option<Breach>,
}

impl Now {
    fn of(v: &crate::app::ServerView) -> Self {
        Self {
            busy: v.loading > 0 || v.connecting,
            // Une erreur du plan reste dite même quand le résumé, lui, est revenu
            error: v.error.clone().or_else(|| v.plan_error.clone().filter(|_| v.plan.is_none())),
            plan: v.plan.clone(),
            unsupported: v.plan_unsupported,
            limited: v.limited.clone(),
            breach: v.intrusion.as_ref().and_then(intrusion::breach),
        }
    }
}

/// Ce que l'en-tête dit du serveur ouvert
struct Head<'a> {
    label: &'a str,
    s: &'a Summary,
    plan: Option<&'a Plan>,
    unsupported: bool,
    busy: bool,
    error: Option<&'a str>,
    /// Cet appareil ne lit qu'un dossier (v0.19) : son nom, vide s'il n'a pas été dit
    limited: Option<&'a str>,
    /// Un signal d'intrusion grave ouvert : il prend le titre
    breach: Option<&'a Breach>,
}

impl<'a> Head<'a> {
    fn of(label: &'a str, s: &'a Summary, now: &'a Now) -> Self {
        Self {
            label,
            s,
            plan: now.plan.as_ref(),
            unsupported: now.unsupported,
            busy: now.busy,
            error: now.error.as_deref(),
            limited: now.limited.as_deref(),
            breach: now.breach.as_ref(),
        }
    }
}

/// Le titre (ce qu'il y a à faire), la phrase qui le complète, l'erreur éventuelle, les
/// machines muettes et les autres serveurs qui demandent quelque chose. Rend
/// ((actualiser, réessayer), où aller).
fn header(ui: &mut egui::Ui, h: &Head<'_>, others: &[Other]) -> ((bool, bool), Option<Go>) {
    let (mut refresh, mut retry, mut go) = (false, false, None);
    let title = match h.plan {
        // Une intrusion grave en cours passe avant toute faille, comme l'Aperçu du dashboard
        _ if h.breach.is_some() => h.breach.map(|b| b.title.clone()).unwrap_or_default(),
        Some(p) if p.urgent_count() > 0 => Need::Urgent(p.urgent_count()).sentence(),
        // Ce qui n'a pas été lu n'est pas sain : le verdict ne vaut que pour ce qui l'a été
        Some(p) if p.useful() > 0 && p.unread() => {
            format!("{} {} à faire", p.useful(), plural(p.useful(), "geste", "gestes"))
        }
        Some(p) if p.useful() > 0 => Need::Todo(p.useful()).sentence(),
        Some(p) if p.unread() => "Rien à corriger dans ce qui a été lu".to_owned(),
        Some(p) if p.actions.iter().any(Action::decided) => "Rien d'autre à faire : le reste est décidé".to_owned(),
        Some(p) if !p.actions.is_empty() => "Rien à faire qui vous concerne".to_owned(),
        Some(_) => "Rien à faire".to_owned(),
        // Un serveur d'avant le plan : ses failles urgentes, faute de gestes
        None if h.unsupported => match if h.s.urgent_relevant > 0 { h.s.urgent_relevant } else { h.s.urgent } {
            0 => "Rien d'urgent".to_owned(),
            n => format!("{n} {}", plural(n as usize, "faille urgente", "failles urgentes")),
        },
        None if h.error.is_some() => "Plan d'action en erreur".to_owned(),
        None => "Calcul du plan d'action…".to_owned(),
    };
    let sub = format!("{}  ·  mis à jour {}", h.label, time::ago(&h.s.generated_at));
    w::page_header(ui, "Vue d'ensemble", &title, &sub, |ui| {
        if w::button_ex(ui, Some(Icon::Refresh), "Actualiser", ButtonKind::Secondary, !h.busy).clicked() {
            refresh = true;
        }
    });
    if let Some(b) = h.breach
        && breach_line(ui, b)
    {
        go = Some(Go::Intrusions);
    }
    if let Some(folder) = h.limited {
        limited_line(ui, folder);
    }
    if let Some(p) = h.plan
        && let Some(g) = plan_line(ui, p)
    {
        go = Some(g);
    }
    if let Some(e) = h.error {
        retry = w::error_banner(ui, e, Some("Réessayer"));
        ui.add_space(theme::S2);
    }
    silent_nodes(ui, h.s);
    if let Some(g) = others_line(ui, others) {
        go = Some(g);
    }
    ((refresh, retry), go)
}

/// La phrase sous le titre : l'entretien en plus, et ce qui attend l'éditeur. Rien s'il n'y a
/// rien à en dire.
fn plan_line(ui: &mut egui::Ui, p: &Plan) -> Option<Go> {
    let upkeep = p.actions.iter().filter(|a| a.upkeep()).count();
    let mut parts: Vec<String> = unread_line(p).into_iter().collect();
    if p.actions.is_empty() {
        parts.push("Aucune faille qui vous concerne n'a de correctif publié.".into());
    } else if upkeep > 0 && p.useful() > 0 {
        parts.push(format!("Plus {upkeep} {} d'entretien, sans urgence.", plural(upkeep, "geste", "gestes")));
    }
    if p.waiting > 0 {
        let n = p.waiting as usize;
        let exploited = match p.waiting_exploited {
            0 => String::new(),
            e => format!(", dont {e} {}", plural(e as usize, "exploitée", "exploitées")),
        };
        parts.push(format!(
            "{n} {} un correctif de l'éditeur{exploited} : rien à faire.",
            plural(n, "faille attend", "failles attendent")
        ));
        parts.extend(never_line(p));
    }
    parts.extend(kernel_line(p));
    if parts.is_empty() {
        return None;
    }
    let mut go = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S2;
        ui.label(theme::T_SM.rich(parts.join(" "), theme::SUB2));
        if p.waiting > 0 && ui.link(theme::T_SM.rich("Les voir", theme::PRIMARY)).clicked() {
            go = Some(Go::Findings(FindingFilter::default()));
        }
    });
    ui.add_space(theme::S4);
    go
}

/// Le signal d'intrusion qui a pris le titre : ce qui le distingue, les autres signaux graves,
/// et un seul lien vers lui. Rend vrai au clic.
fn breach_line(ui: &mut egui::Ui, b: &Breach) -> bool {
    let text = match b.more {
        0 => b.detail.clone(),
        n => format!("{}  ·  et {n} {}", b.detail, plural(n, "autre signal grave", "autres signaux graves")),
    };
    let mut clicked = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S2;
        ui.label(theme::T_SM.rich(text, theme::ROSE));
        clicked = ui.link(theme::T_SM.rich("Voir le signal", theme::PRIMARY)).clicked();
    });
    ui.add_space(theme::S3);
    clicked
}

/// Un appareil limité à un dossier : ce qu'il voit, dit une fois, sans rien d'une panne
fn limited_line(ui: &mut egui::Ui, folder: &str) {
    w::card_with(ui, theme::PANEL, theme::BORDER, theme::S3, |ui| {
        ui.horizontal(|ui| {
            w::icon_square(ui, Icon::Lock, 14.0, theme::SUB2);
            let text = format!(
                "{} : ses failles et son plan, en lecture seule. Machines, analyses, historique et intrusions demandent un accès complet.",
                crate::app::limited_sentence(folder)
            );
            ui.add(egui::Label::new(theme::T_SM.rich(text, theme::SUB2)).wrap());
        });
    });
    ui.add_space(theme::S2);
}

/// La réserve du verdict : ce qu'Argonis n'a pas pu lire, nommé, comme l'Aperçu du dashboard
fn unread_line(p: &Plan) -> Option<String> {
    let mut named = p.unread_sources();
    let n = p.unread_targets();
    if n > 0 {
        named.push(format!("{n} {}", plural(n, "cible non lue", "cibles non lues")));
    }
    let its = if named.len() == 1 && n <= 1 { "ses" } else { "leurs" };
    (!named.is_empty()).then(|| format!("{} : {its} failles sont inconnues, pas absentes.", named.join(", ")))
}

/// Parmi les failles en attente, celles d'un système en fin de support n'auront jamais de
/// correctif là : la migration est le seul geste. Depuis v0.18, une faille qui attend aussi sur
/// un système suivi y compte (`waiting_followed` dit alors s'il reste de quoi attendre).
fn never_line(p: &Plan) -> Option<String> {
    let n = p.waiting_never.min(p.waiting) as usize;
    let paid = if p.waiting_never_paid { " (hors support payant)" } else { "" };
    let all = p.waiting_followed.map_or(n == p.waiting as usize, |f| f == 0);
    (n > 0).then(|| match n {
        1 if all => format!("Elle n'en aura jamais : son système n'est plus suivi{paid}."),
        _ if all => format!("Aucune n'en aura jamais : leur système n'est plus suivi{paid}."),
        1 => format!("1 d'entre elles n'en aura jamais là où son système n'est plus suivi{paid}."),
        _ => format!("{n} d'entre elles n'en auront jamais là où leur système n'est plus suivi{paid}."),
    })
}

/// Le noyau d'une machine dont une faille exploitée n'a pas de correctif publié : rien à
/// installer, mais à savoir (le reste des failles en attente tient dans la phrase commune)
fn kernel_line(p: &Plan) -> Option<String> {
    let hit: Vec<String> = p
        .kernels
        .iter()
        .filter(|k| k.state == "waiting" && !k.exploited.is_empty())
        .map(|k| match k.os_ended.as_str() {
            "" => format!("{} ({})", k.name, k.exploited.join(", ")),
            os => format!("{} ({} ; {os} plus suivi, aucun noyau ne viendra)", k.name, k.exploited.join(", ")),
        })
        .collect();
    (!hit.is_empty()).then(|| format!("Noyau sans correctif publié, faille exploitée en vrai : {}.", hit.join(", ")))
}

/// Une machine muette : son inventaire vieillit, c'est la seule chose à dire sur les machines
fn silent_nodes(ui: &mut egui::Ui, s: &Summary) {
    for n in s.nodes.iter().filter(|n| n.silent && !n.revoked) {
        let text = silent_text(n);
        w::card_with(ui, theme::PANEL, theme::BORDER, theme::S3, |ui| {
            ui.horizontal(|ui| {
                w::dot(ui, Need::Silent(1).color());
                ui.add(egui::Label::new(theme::T_SM.rich(text, theme::SUB2)).wrap());
            });
        });
        ui.add_space(theme::S2);
    }
}

/// « La machine vps2 n'a rien envoyé depuis 3 j. » suivi de la raison connue
fn silent_text(n: &Node) -> String {
    let never = n.last_seen.is_empty() || n.last_seen.starts_with("0001-");
    let mut text = if never {
        format!("La machine {} n'a encore envoyé aucun inventaire.", n.name)
    } else {
        format!("La machine {} n'a rien envoyé depuis {}.", n.name, time::since(&n.last_seen))
    };
    // La raison signalée par la machine, sinon ce que le principal en sait
    let why = if n.last_error.is_empty() { &n.hint } else { &n.last_error };
    if !why.is_empty() {
        text.push(' ');
        text.push_str(why);
    }
    text
}

/// Les autres serveurs qui demandent quelque chose, en une ligne : un clic ouvre le serveur
fn others_line(ui: &mut egui::Ui, others: &[Other]) -> Option<Go> {
    if others.is_empty() {
        return None;
    }
    let mut go = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S3;
        ui.label(theme::T_SM.rich("Ailleurs :", theme::SUB));
        for (id, name, need) in others {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = theme::S1;
                w::dot(ui, need.color());
                let r = ui.link(theme::T_SM.rich(format!("{name}, {}", need.short()), theme::SUB2));
                if r.clicked() {
                    go = Some(Go::Server(id.clone()));
                }
            });
        }
    });
    ui.add_space(theme::S3);
    go
}

/// Une part du plan : son titre, sa note, ses gestes, et s'ils sont dépliés
struct Part<'a> {
    title: &'static str,
    note: String,
    acts: Vec<&'a Action>,
    open: bool,
}

/// Les gestes utiles, en trois parts : PR prêtes, urgents, puis le reste
fn parts(plan: &Plan) -> Vec<Part<'_>> {
    let (ready, rest): (Vec<&Action>, Vec<&Action>) =
        plan.actions.iter().filter(|a| a.useful()).partition(|a| a.ready_to_merge);
    let (now, next): (Vec<&Action>, Vec<&Action>) = rest.into_iter().partition(|a| a.is_urgent());
    let mut out = Vec::new();
    if !ready.is_empty() {
        let note = format!("{} {}", ready.len(), plural(ready.len(), "PR prête", "PR prêtes"));
        out.push(Part { title: "À fusionner", note, acts: ready, open: true });
    }
    if !now.is_empty() {
        out.push(Part { title: "Maintenant", note: String::new(), acts: now, open: true });
    }
    if !next.is_empty() {
        let title = if out.is_empty() { "À faire" } else { "Ensuite" };
        out.push(Part { title, note: String::new(), acts: next, open: false });
    }
    out
}

/// Une part : son titre, puis une carte par geste
fn section(ui: &mut egui::Ui, key: usize, part: &Part<'_>, decide: bool) -> Option<Go> {
    ui.add_space(theme::S2);
    w::section_title(ui, part.title, &part.note);
    ui.add_space(theme::S2);
    cards(ui, ("part", key), &part.acts, Show { open: part.open, decide })
}

/// Comment montrer une carte : dépliée, et si le serveur sait décider d'un geste
#[derive(Clone, Copy)]
struct Show {
    open: bool,
    decide: bool,
}

fn cards(ui: &mut egui::Ui, key: (&str, usize), acts: &[&Action], show: Show) -> Option<Go> {
    let mut go = None;
    for (i, a) in acts.iter().enumerate() {
        if let Some(g) = action_card(ui, (key, i), a, show) {
            go = Some(g);
        }
        ui.add_space(theme::GAP);
    }
    go
}

/// Les gestes décidés : hors des urgents tant que la décision tient, repliés sous une ligne
fn decided(ui: &mut egui::Ui, plan: &Plan, decide: bool) -> Option<Go> {
    let acts: Vec<&Action> = plan.actions.iter().filter(|a| a.decided()).collect();
    if acts.is_empty() {
        return None;
    }
    let mut go = None;
    ui.add_space(theme::S2);
    let n = acts.len();
    let head = format!("Décidés  ·  {n} {}, de retour s'ils changent", plural(n, "geste", "gestes"));
    egui::CollapsingHeader::new(theme::T_SM.rich(head, theme::SUB)).id_salt("decided").default_open(false).show(
        ui,
        |ui| {
            ui.add_space(theme::S2);
            go = cards(ui, ("decided", 0), &acts, Show { open: false, decide });
        },
    );
    go
}

/// L'entretien : les gestes qui ne corrigent que du bruit, repliés sous une ligne
fn upkeep(ui: &mut egui::Ui, plan: &Plan, decide: bool) -> Option<Go> {
    let acts: Vec<&Action> = plan.actions.iter().filter(|a| a.upkeep()).collect();
    if acts.is_empty() {
        return None;
    }
    let mut go = None;
    ui.add_space(theme::S2);
    let n = acts.len();
    // Un geste d'entretien ne corrige rien qui vous concerne : du bruit, aucune faille connue (la
    // migration d'un service plus maintenu), ou le soin du parc (sauvegarde, Argonis en retard)
    let head = format!("Entretien  ·  {n} {}, sans urgence", plural(n, "geste", "gestes"));
    egui::CollapsingHeader::new(theme::T_SM.rich(head, theme::SUB)).id_salt("upkeep").default_open(false).show(
        ui,
        |ui| {
            ui.add_space(theme::S2);
            go = cards(ui, ("upkeep", 0), &acts, Show { open: false, decide });
        },
    );
    go
}

/// Demande d'amener à l'écran le geste `action` à la prochaine image (clic sur une notification)
pub fn focus(ctx: &egui::Context, action: &str) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique(FOCUS), action.to_owned()));
}

const FOCUS: &str = "overview-focus-action";

/// Une action : quoi faire, où, ce que ça corrige ; comment, déplié ou replié.
fn action_card(
    ui: &mut egui::Ui,
    key: impl std::hash::Hash + std::fmt::Debug + Copy,
    a: &Action,
    show: Show,
) -> Option<Go> {
    let mut go = None;
    let r = ui.scope(|ui| {
        w::card(ui, |ui| {
            ui.spacing_mut().item_spacing.y = theme::S1;
            go = action_head(ui, a);
            if show.open {
                how(ui, key, a, show.decide, &mut go);
            } else {
                egui::CollapsingHeader::new(theme::T_XS.rich("Comment faire", theme::SUB))
                    .id_salt(("act_how", key))
                    .show(ui, |ui| how(ui, key, a, show.decide, &mut go));
            }
        });
    });
    // Le geste d'une notification cliquée : amené en haut de l'écran, une fois
    let id = egui::Id::unique(FOCUS);
    if ui.ctx().data(|d| d.get_temp::<String>(id)).is_some_and(|f| f == a.id) {
        ui.ctx().data_mut(|d| d.remove::<String>(id));
        r.response.scroll_to_me(Some(egui::Align::TOP));
    }
    // L'urgence se lit sur le bord : une barre rose, la seule couleur vive de la carte
    if a.is_urgent() {
        let rect = r.response.rect;
        let bar = egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + 3.0, rect.bottom()));
        ui.painter().rect_filled(bar, 0.0, theme::ROSE);
    }
    go
}

/// Comment faire : les étapes, la commande, les liens, les failles corrigées
fn how(
    ui: &mut egui::Ui,
    key: impl std::hash::Hash + std::fmt::Debug + Copy,
    a: &Action,
    decide_too: bool,
    go: &mut Option<Go>,
) {
    // Les remarques communes à plusieurs gestes sont dites une fois, au pied de la page
    let own: Vec<&String> = a.steps.iter().filter(|s| !a.notes.contains(s)).collect();
    if !own.is_empty() {
        ui.add_space(theme::S2);
        steps(ui, &own);
    }
    if !a.command.is_empty() {
        ui.add_space(theme::S2);
        command_box(ui, &a.command);
    }
    if !a.verify.is_empty() {
        ui.add_space(theme::S2);
        ui.label(theme::T_XS.rich("Vérifier après coup", theme::SUB));
        command_box(ui, &a.verify);
    }
    if !a.links.is_empty() {
        ui.add_space(theme::S2);
        links(ui, a);
    }
    if !a.vulns.is_empty() {
        ui.add_space(theme::S1);
        if let Some(g) = vulns(ui, key, a) {
            *go = Some(g);
        }
    }
    // Un serveur qui ne sait pas décider d'un geste (v0.14 et avant) : rien à proposer
    if decide_too && let Some(g) = decide(ui, key, a) {
        *go = Some(g);
    }
}

/// Décider du geste entier : en cours, reporté, risque accepté (avec sa raison), ou retirer la
/// décision. Le serveur la fait tomber d'elle-même si le geste change ou presse davantage.
fn decide(ui: &mut egui::Ui, key: impl std::hash::Hash + std::fmt::Debug + Copy, a: &Action) -> Option<Go> {
    let mut go = None;
    let label = if a.decision.is_some() { "Changer la décision" } else { "Décider de ce geste" };
    egui::CollapsingHeader::new(theme::T_XS.rich(label, theme::SUB)).id_salt(("act_decide", key)).show(ui, |ui| {
        let note_id = ui.make_persistent_id(("decide-note", &a.id));
        let days_id = ui.make_persistent_id(("decide-days", &a.id));
        let mut note: String = ui.data(|d| d.get_temp(note_id)).unwrap_or_default();
        let mut days: u64 = ui.data(|d| d.get_temp(days_id)).unwrap_or(30);
        if w::text_field(ui, &mut note, "Pourquoi ? (obligatoire pour accepter le risque)", 420.0).changed() {
            ui.data_mut(|d| d.insert_temp(note_id, note.clone()));
        }
        ui.add_space(theme::S1);
        let mut why = note.trim().to_owned();
        let mut chosen: Option<&'static str> = None;
        ui.horizontal(|ui| {
            // Une sauvegarde qu'Argonis ne voit pas (instantané de l'hébergeur) se dit d'un clic
            if a.kind == "backup"
                && a.decision.is_none()
                && w::button(ui, "Sauvegardée ailleurs", ButtonKind::Secondary)
                    .on_hover_text("Risque accepté, raison « sauvegardée ailleurs » : le geste se range")
                    .clicked()
            {
                chosen = Some("accepted");
                why = if why.is_empty() { ELSEWHERE.to_owned() } else { why.clone() };
            }
            if w::button(ui, "En cours", ButtonKind::Secondary).clicked() {
                chosen = Some("in_progress");
            }
            let options: Vec<(u64, String)> = [7, 30, 90].iter().map(|d| (*d, format!("{d} jours"))).collect();
            if w::select(ui, ("decide-days", key), &mut days, &options, 90.0) {
                ui.data_mut(|d| d.insert_temp(days_id, days));
            }
            if w::button(ui, "Reporter", ButtonKind::Secondary).clicked() {
                chosen = Some("postponed");
            }
            if w::button_ex(ui, None, "Accepter le risque", ButtonKind::Secondary, !why.is_empty()).clicked() {
                chosen = Some("accepted");
            }
            if a.decision.is_some() && w::button(ui, "Retirer la décision", ButtonKind::Ghost).clicked() {
                chosen = Some("open");
            }
        });
        if let Some(status) = chosen {
            go = Some(Go::Decide(GestureDecision { action: a.id.clone(), status, note: why, days }));
        }
        ui.label(theme::T_XS.rich(
            "Le geste sort des urgents et des alertes ; il revient de lui-même s'il change ou presse davantage.",
            theme::SUB,
        ));
    });
    go
}

/// La raison d'une base sauvegardée hors de la vue d'Argonis, comme le dashboard
const ELSEWHERE: &str = "sauvegardée ailleurs";

/// Le titre du geste, le bouton vers ses failles, et en une ligne : où, ce qu'il corrige
fn action_head(ui: &mut egui::Ui, a: &Action) -> Option<Go> {
    let mut go = None;
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(theme::F_MD.rich(&a.title, theme::TEXT)).wrap());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // Un geste qui ne corrige aucune faille (fermer un accès, redémarrer) n'en a pas à montrer
            if a.fixes > 0
                && w::button_ex(ui, Some(Icon::ChevronRight), "Ses failles", ButtonKind::Ghost, true).clicked()
                && let Some(t) = a.targets.first()
            {
                go = Some(Go::Findings(FindingFilter { target: t.id.clone(), ..Default::default() }));
            }
        });
    });
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S2;
        ui.label(theme::T_SM.rich(gain(a), if a.exploited > 0 { theme::ROSE } else { theme::SUB2 }));
        // Où : les projets d'un geste regroupé, sinon les cibles, sauf quand le titre le dit déjà
        if let Some(w) = place(a) {
            ui.label(theme::T_SM.rich(format!("·  {w}"), theme::SUB));
        }
        if let Some(t) = a.auto.as_ref().and_then(auto_note) {
            ui.label(theme::T_SM.rich(format!("·  {t}"), theme::WARNING));
        }
        if let Some(t) = a.service.as_ref().and_then(|s| service_note(s, a.kind == "expose")) {
            ui.label(theme::T_SM.rich(format!("·  {t}"), theme::SUB));
        }
        // Changer de série n'est pas un geste rapide : le dire, la version visée au survol
        if a.series_change {
            let r = ui.label(theme::T_SM.rich("·  changement de série, à préparer à part", theme::WARNING));
            if !a.next_series.is_empty() {
                r.on_hover_text(format!("Dernière version publiée : {}", a.next_series));
            }
        }
    });
    if let Some(d) = &a.decision {
        let (text, color) = decision_note(d);
        let r = ui.add(egui::Label::new(theme::T_SM.rich(text, color)).wrap());
        if !d.decided_at.is_empty() {
            r.on_hover_text(format!("Décidé le {}", time::date(&d.decided_at)));
        }
    }
    go
}

/// Où se fait le geste, en peu de mots : les projets d'une reconstruction regroupée, le
/// cluster de k3s, ou les cibles (trois au plus) avec le nombre de nœuds d'un réplica. Rien
/// quand le titre nomme déjà la seule cible.
fn place(a: &Action) -> Option<String> {
    fn few(names: &[&str]) -> String {
        match names {
            [a, b, c, _, ..] => format!("{a}, {b}, {c} +{}", names.len() - 3),
            _ => names.join(", "),
        }
    }
    if a.projects.len() > 1 {
        let names: Vec<&str> = a.projects.iter().map(String::as_str).collect();
        return Some(format!("{} projets : {}", names.len(), few(&names)));
    }
    let names: Vec<String> = a
        .targets
        .iter()
        .map(|t| match t.nodes.len() {
            0 | 1 => t.name.clone(),
            n => format!("{} ({n} nœuds)", t.name),
        })
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let k3s = a.service.as_ref().is_some_and(|s| s.name == "k3s") && !a.project.is_empty();
    if k3s && !a.title.contains(&a.project) {
        return Some(format!("cluster {} : {}", a.project, few(&names)));
    }
    match names.as_slice() {
        [] => None,
        [only] if a.title.contains(only) => None,
        _ => Some(few(&names)),
    }
}

/// La décision sur le geste, en une ligne : ce qui a été décidé et pourquoi, ou qu'elle est
/// tombée et pourquoi (le geste est alors de nouveau à faire)
fn decision_note(d: &ActionDecision) -> (String, egui::Color32) {
    let label = if d.status_label.is_empty() { d.status.as_str() } else { d.status_label.as_str() };
    if d.lapsed {
        let why = if d.why.is_empty() { String::new() } else { format!(" : {}", d.why) };
        return (format!("Décision « {label} » tombée{why}"), theme::WARNING);
    }
    let mut text = label.to_owned();
    if d.status == "postponed" && !d.until.is_empty() {
        text = format!("{text} jusqu'au {}", time::date(&d.until));
    }
    if !d.note.is_empty() {
        text = format!("{text}  ·  {}", d.note);
    }
    (text, theme::GOLD)
}

/// Les mises à jour automatiques qui ne passent plus : depuis quand. Rien quand elles
/// installeront seules les correctifs (le titre le dit).
fn auto_note(auto: &ActionAuto) -> Option<String> {
    (auto.state == "stalled").then(|| {
        if auto.last_run.is_empty() {
            "dernier passage inconnu".to_owned()
        } else {
            format!("dernier passage il y a {}", time::since(&auto.last_run))
        }
    })
}

/// Ce qui compte d'un service pour décider : fin de support, joignabilité (sauf pour un geste
/// d'exposition, dont le titre dit déjà le port), arrêt. « En public » seulement quand il est
/// ouvert sur Internet (`reach`) : sur une machine sans adresse publique, c'est à vérifier.
fn service_note(s: &ActionService, expose: bool) -> Option<String> {
    let mut parts = Vec::new();
    if s.ended {
        let since = day(&s.eol).map_or_else(String::new, |d| format!(" depuis le {d}"));
        parts.push(format!("branche {} plus maintenue{since}", s.branch));
    }
    let reach = match s.reach() {
        "internet" => Some("écoute en public"),
        "check" => Some("écoute sur toutes les interfaces (à vérifier)"),
        _ => None,
    };
    if let Some(reach) = reach.filter(|_| !expose) {
        parts.push(if s.ports.is_empty() { reach.to_owned() } else { format!("{reach} sur {}", s.ports.join(", ")) });
    }
    if s.state == "stopped" {
        parts.push("arrêté".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// « 31/10/2024 » depuis « 2024-10-31 »
fn day(iso: &str) -> Option<String> {
    let mut it = iso.splitn(3, '-');
    let (y, m, d) = (it.next()?, it.next()?, it.next()?);
    (y.len() == 4 && m.len() == 2 && d.len() == 2).then(|| format!("{d}/{m}/{y}"))
}

/// Les remarques communes à plusieurs gestes, dites une fois
fn notes(ui: &mut egui::Ui, plan: &Plan) {
    let mut seen: Vec<&String> = Vec::new();
    for n in plan.actions.iter().flat_map(|a| &a.notes) {
        if !seen.contains(&n) {
            seen.push(n);
        }
    }
    if seen.is_empty() {
        return;
    }
    ui.add_space(theme::S3);
    for n in seen {
        ui.add(egui::Label::new(theme::T_XS.rich(n.as_str(), theme::SUB)).wrap());
    }
}

/// « 3 failles corrigées, dont 1 exploitée », ou « jusqu'à 12 failles corrigées » ; un geste
/// qui ne corrige aucune faille dit ce qu'il fait, comme le dashboard. Fermer un accès ou
/// réduire l'exposition contient les failles sans les corriger.
fn gain(a: &Action) -> String {
    if a.fixes == 0 {
        return match a.kind.as_str() {
            "expose" if a.to_check => "accès à vérifier",
            "expose" => "accès à fermer",
            "harden" => "réglage à corriger",
            "restart" => "redémarrage en attente",
            // k3s ou RKE2 dont une version manque : rien n'est évalué (v0.20)
            "service" if a.version_check == "unknown" => "geste non évalué",
            "service" if a.service.as_ref().is_some_and(|s| s.migrate) => "sans correctif à venir",
            "version" => return version_gain(a),
            "os_eol" => return eol_gain(a),
            "argonis" => "mise à jour d'Argonis",
            "backup" => "sauvegarde à mettre en place",
            "coverage" => "nœuds sans Argonis",
            "unread" => return unread_gain(a),
            _ => "aucune faille connue",
        }
        .to_owned();
    }
    let (one, many) = if matches!(a.kind.as_str(), "mitigate" | "expose" | "harden") {
        ("faille contenue", "failles contenues")
    } else {
        ("faille corrigée", "failles corrigées")
    };
    let exploited = match a.exploited {
        0 => String::new(),
        e => format!(", dont {e} {}", plural(e as usize, "exploitée", "exploitées")),
    };
    format!("{}{} {}{exploited}", if a.up_to { "jusqu'à " } else { "" }, a.fixes, plural(a.fixes as usize, one, many))
}

/// Une version non déterminée (v0.20) : ses failles ne sont pas évaluées, ni dans un sens ni
/// dans l'autre ; les exploitées le sont ailleurs, rien ne dit qu'elles touchent celle-ci
fn version_gain(a: &Action) -> String {
    let Some(v) = a.version.as_ref().filter(|v| v.vulns > 0) else { return "failles non évaluées".to_owned() };
    let exploited = match v.exploited {
        0 => String::new(),
        e => format!(", dont {e} {} ailleurs", plural(e as usize, "exploitée", "exploitées")),
    };
    format!("{} {}{exploited}", v.vulns, plural(v.vulns as usize, "faille non évaluée", "failles non évaluées"))
}

/// Un système en fin de support sans reconstruction fondue : ses failles n'auront plus de
/// correctif, c'est ce qu'il y a à savoir
fn eol_gain(a: &Action) -> String {
    let pro = a.os.as_ref().is_some_and(|o| o.phase == "pro");
    match a.os.as_ref().map_or(0, |o| o.waiting) {
        0 if pro => "correctifs avec Ubuntu Pro seulement".to_owned(),
        // Aucune faille en attente n'est pas aucune faille : elles ne sont plus publiées (v0.19)
        0 => "système plus suivi, ses failles ne sont plus publiées".to_owned(),
        n if pro => format!("{n} {} sans correctif gratuit", plural(n as usize, "faille", "failles")),
        n => format!("{n} {} sans correctif à venir", plural(n as usize, "faille", "failles")),
    }
}

/// Ce que dit un geste `unread` : une source entière, ou des cibles, dont les failles sont
/// inconnues
fn unread_gain(a: &Action) -> String {
    match a.unread.as_ref().and_then(|u| u.source.as_ref()) {
        Some(s) if s.partial() => {
            format!("{} {}", s.unread, plural(s.unread as usize, "instance non lue", "instances non lues"))
        }
        // Présente mais coupée par la configuration (v0.19) : la commande la rallume
        Some(s) if s.off() && s.kind == "coolify" => "projets Coolify non reliés".to_owned(),
        Some(s) if s.off() => "source présente, coupée par la configuration".to_owned(),
        Some(_) => "source non lue".to_owned(),
        None => {
            let n = a.targets.len().max(1);
            format!("{n} {}", plural(n, "cible non lue", "cibles non lues"))
        }
    }
}

/// Les liens de l'action (avis, notes de version)
fn links(ui: &mut egui::Ui, a: &Action) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = theme::S4;
        for l in &a.links {
            ui.hyperlink_to(theme::T_SM.rich(format!("{} ↗", l.label), theme::PRIMARY), &l.url);
        }
    });
}

/// Les étapes, numérotées
fn steps(ui: &mut egui::Ui, steps: &[&String]) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 2.0;
        ui.spacing_mut().interact_size.y = 20.0;
        for (i, step) in steps.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = theme::S2;
                ui.label(theme::T_MONO_XS.rich(format!("{}.", i + 1), theme::SUB));
                ui.label(theme::T_SM.rich(step.as_str(), theme::SUB2));
            });
        }
    });
}

/// La commande, avec un bouton qui la copie
fn command_box(ui: &mut egui::Ui, command: &str) {
    w::inset_box(ui, egui::Margin::symmetric(12, 10), theme::R_SM, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.add(egui::Label::new(theme::T_MONO.rich(command, theme::TEXT)).wrap());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if w::button_ex(ui, None, "Copier", ButtonKind::Secondary, true).clicked() {
                    ui.ctx().copy_text(command.to_owned());
                }
            });
        });
    });
}

/// Les failles que corrige l'action, repliées ; un clic en ouvre une
fn vulns(ui: &mut egui::Ui, key: impl std::hash::Hash + std::fmt::Debug + Copy, a: &Action) -> Option<Go> {
    let mut go = None;
    egui::CollapsingHeader::new(theme::T_XS.rich("Voir les failles", theme::SUB)).id_salt(("act_vulns", key)).show(
        ui,
        |ui| {
            // Un geste de dépendances range chaque faille sous son paquet (v0.19), comme le dashboard
            for p in &a.packages {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = theme::S2;
                    let ink = if p.exploited { theme::ROSE } else { theme::SUB2 };
                    ui.label(theme::T_XS.rich(package_line(p), ink));
                    go = vuln_links(ui, &p.vulns).or_else(|| go.take());
                });
            }
            if !a.packages.is_empty() {
                return;
            }
            ui.horizontal_wrapped(|ui| {
                go = vuln_links(ui, &a.vulns);
                let more = a.fixes as usize - a.vulns.len().min(a.fixes as usize);
                if more > 0 {
                    ui.label(theme::T_XS.rich(format!("et {more} autres"), theme::SUB));
                }
            });
        },
    );
    go
}

/// Un lien par faille ; le clic en ouvre la fiche
fn vuln_links(ui: &mut egui::Ui, ids: &[String]) -> Option<Go> {
    let mut go = None;
    for v in ids {
        if ui.link(theme::T_MONO_XS.rich(v, theme::SUB2)).clicked() {
            go = Some(Go::Vuln(v.clone()));
        }
    }
    go
}

/// « log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) : »
fn package_line(p: &argonis_client::model::ActionPackage) -> String {
    let at = if p.r#where.is_empty() { String::new() } else { format!(" (dans {})", p.r#where) };
    format!("{} {} → {}{at} :", p.name, p.from, p.to)
}

/// Le bandeau du pré : une lanterne par faille critique ouverte, des lucioles pendant une
/// collecte, la brume quand une machine se tait (docs/design/atlas.md, grammaire du pré).
fn band(ui: &mut egui::Ui, s: &Summary) {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::Vec2::new(width, 96.0), egui::Sense::hover());
    let running = s.last_scan.as_ref().is_some_and(|l| l.status == "running");
    let fog = s
        .nodes
        .iter()
        .filter(|n| n.silent && !n.revoked)
        .map(|n| time::days_since(&n.last_seen).max(1))
        .max()
        .unwrap_or(0);
    let sc = landscape::Scene::now(s.counts.critical, running, fog);
    landscape::paint(ui, rect, &sc);
    ui.painter().rect_stroke(rect, theme::r(theme::R_LG), w::stroke(theme::BORDER), egui::StrokeKind::Inside);
    resp.on_hover_text(landscape::says(&sc));
    ui.add_space(theme::S4);
}

/// Le pied : le bruit écarté, et où le voir ; l'absence de dépôt connecté, une fois.
fn foot(ui: &mut egui::Ui, s: &Summary, plan: &Plan) -> Option<Go> {
    if plan.no_repo {
        ui.add_space(theme::S4);
        ui.label(theme::T_XS.rich("Aucun dépôt d'infrastructure connecté.", theme::SUB)).on_hover_text(
            "Ajoutez vos dépôts dans les réglages du serveur (dashboard, Réglages, Connecteurs) : chaque geste dira où la version est écrite et quelle PR de Renovate la monte.",
        );
    }
    if s.noise == 0 {
        return None;
    }
    ui.add_space(theme::S4);
    let mut go = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let n = s.noise as usize;
        let text =
            format!("{n} {} comme bruit, chacune avec sa raison", plural(n, "faille écartée", "failles écartées"));
        if ui.link(theme::T_XS.rich(text, theme::SUB)).clicked() {
            go = Some(Go::Findings(FindingFilter { relevance: "noise".into(), ..Default::default() }));
        }
    });
    go
}

/// Un serveur d'avant le plan d'action : le dire, et mener aux seules failles urgentes.
fn old_server(ui: &mut egui::Ui, s: &Summary) -> Option<Go> {
    let mut go = None;
    w::card(ui, |ui| {
        ui.spacing_mut().item_spacing.y = theme::S2;
        ui.label(theme::T_SM.rich(
            "Ce serveur Argonis est trop ancien pour dire quoi faire, geste par geste : mettez-le à jour.",
            theme::SUB,
        ));
        let urgent = if s.urgent_relevant > 0 { s.urgent_relevant } else { s.urgent };
        if urgent > 0 && w::button(ui, "Voir les failles urgentes", ButtonKind::Primary).clicked() {
            go = Some(Go::Findings(FindingFilter { priority: "urgent".into(), ..Default::default() }));
        }
    });
    go
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_says_what_helps_decide() {
        let mut svc = ActionService {
            branch: "5.0".into(),
            eol: "2024-10-31".into(),
            ended: true,
            public: true,
            ports: vec!["27017".into()],
            ..Default::default()
        };
        assert_eq!(
            service_note(&svc, false).as_deref(),
            Some("branche 5.0 plus maintenue depuis le 31/10/2024 · écoute en public sur 27017")
        );
        svc.ended = false;
        // Toutes les interfaces d'une machine sans adresse publique : pas « en public »
        svc.reach = "check".into();
        assert_eq!(
            service_note(&svc, false).as_deref(),
            Some("écoute sur toutes les interfaces (à vérifier) sur 27017")
        );
        svc.reach = "local".into();
        assert_eq!(service_note(&svc, false), None, "public sans être ouvert sur Internet : rien à en dire");
        svc.reach.clear();
        svc.public = false;
        assert_eq!(service_note(&svc, false), None, "rien d'utile à dire : rien d'affiché");
        let migration = Action { fixes: 0, ..Default::default() };
        assert_eq!(gain(&migration), "aucune faille connue");
    }

    #[test]
    fn a_gesture_without_fix_says_what_it_does() {
        let a = |kind: &str| Action { kind: kind.into(), ..Default::default() };
        assert_eq!(gain(&a("expose")), "accès à fermer");
        assert_eq!(gain(&Action { to_check: true, ..a("expose") }), "accès à vérifier");
        assert_eq!(gain(&a("restart")), "redémarrage en attente");
        assert_eq!(gain(&a("harden")), "réglage à corriger");
        // v0.20 : version non déterminée, et k3s dont une version manque
        let ver = Action {
            version: Some(argonis_client::model::ActionVersion { vulns: 12, exploited: 3, ..Default::default() }),
            ..a("version")
        };
        assert_eq!(gain(&ver), "12 failles non évaluées, dont 3 exploitées ailleurs");
        assert_eq!(gain(&a("version")), "failles non évaluées");
        assert_eq!(gain(&Action { version_check: "unknown".into(), ..a("service") }), "geste non évalué");
        // Fermer un accès contient les failles, sans les corriger
        assert_eq!(gain(&Action { fixes: 2, ..a("expose") }), "2 failles contenues");
        assert_eq!(gain(&Action { fixes: 1, ..a("kernel") }), "1 faille corrigée");
        // L'entretien dit ce qu'il fait ; un système en fin de support, ce qui n'aura pas de correctif
        assert_eq!(gain(&a("argonis")), "mise à jour d'Argonis");
        assert_eq!(gain(&a("backup")), "sauvegarde à mettre en place");
        assert_eq!(gain(&a("coverage")), "nœuds sans Argonis");
        assert_eq!(gain(&a("os_eol")), "système plus suivi, ses failles ne sont plus publiées");
        let os = argonis_client::model::ActionOs { phase: "ended".into(), waiting: 4, ..Default::default() };
        assert_eq!(gain(&Action { os: Some(os), ..a("os_eol") }), "4 failles sans correctif à venir");
        // Ubuntu après sa maintenance standard : les correctifs viennent, mais payants
        let pro = argonis_client::model::ActionOs { phase: "pro".into(), waiting: 2, ..Default::default() };
        assert_eq!(gain(&Action { os: Some(pro), ..a("os_eol") }), "2 failles sans correctif gratuit");
    }

    #[test]
    fn what_was_not_read_is_named() {
        let source = |failures, unread| Action {
            kind: "unread".into(),
            unread: Some(argonis_client::model::ActionUnread {
                cause: "source".into(),
                source: Some(argonis_client::model::UnreadSource {
                    label: "Kubernetes du cluster prod".into(),
                    failures,
                    unread,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(gain(&source(2, 0)), "source non lue");
        assert_eq!(gain(&source(0, 3)), "3 instances non lues");
        let targets = Action {
            kind: "unread".into(),
            targets: vec![argonis_client::model::ActionTarget::default(); 2],
            unread: Some(argonis_client::model::ActionUnread { cause: "denied".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(gain(&targets), "2 cibles non lues");
        let p = Plan { actions: vec![source(2, 0), targets], ..Default::default() };
        assert!(p.unread());
        assert_eq!(
            unread_line(&p).as_deref(),
            Some("Kubernetes du cluster prod non lu, 2 cibles non lues : leurs failles sont inconnues, pas absentes.")
        );
        assert_eq!(unread_line(&Plan::default()), None);
        let one = Plan { actions: vec![source(1, 0)], ..Default::default() };
        assert_eq!(
            unread_line(&one).as_deref(),
            Some("Kubernetes du cluster prod non lu : ses failles sont inconnues, pas absentes.")
        );
        // v0.19 : présente mais coupée par la configuration (ni échec ni instance non lue)
        assert_eq!(gain(&source(0, 0)), "source présente, coupée par la configuration");
        let off = Plan { actions: vec![source(0, 0)], ..Default::default() };
        assert_eq!(
            unread_line(&off).as_deref(),
            Some("Kubernetes du cluster prod non lu : ses failles sont inconnues, pas absentes.")
        );
    }

    #[test]
    fn a_system_out_of_support_without_waiting_flaws_is_not_said_clean() {
        let eol = |waiting| Action {
            kind: "os_eol".into(),
            os: Some(argonis_client::model::ActionOs { phase: "ended".into(), waiting, ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(gain(&eol(0)), "système plus suivi, ses failles ne sont plus publiées");
        assert_eq!(gain(&eol(3)), "3 failles sans correctif à venir");
    }

    #[test]
    fn a_dependency_package_names_its_target_version_and_file() {
        let p = argonis_client::model::ActionPackage {
            name: "log4j-core".into(),
            from: "2.14.1".into(),
            to: "2.25.4".into(),
            r#where: "/app/lib/log4j-core-2.14.1.jar".into(),
            ..Default::default()
        };
        assert_eq!(package_line(&p), "log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar) :");
        let declared = argonis_client::model::ActionPackage { r#where: String::new(), ..p };
        assert_eq!(package_line(&declared), "log4j-core 2.14.1 → 2.25.4 :");
    }

    #[test]
    fn an_exposure_to_check_stays_to_do_as_on_the_dashboard() {
        let a = Action { kind: "expose".into(), to_check: true, relevant: Some(0), ..Default::default() };
        assert!(a.useful() && !a.upkeep());
    }

    #[test]
    fn upkeep_is_never_urgent_whatever_the_server_says() {
        let a = |kind: &str| Action { kind: kind.into(), urgent: true, relevant: Some(3), ..Default::default() };
        for k in ["argonis", "backup", "coverage", "unread", "version"] {
            assert!(!a(k).is_urgent() && !a(k).useful() && a(k).upkeep(), "{k}");
        }
        assert!(a("os_eol").is_urgent(), "une reconstruction urgente fondue reste urgente");
        let p = Plan { actions: vec![a("backup"), a("image")], ..Default::default() };
        assert_eq!(p.urgent_count(), 1);
    }

    #[test]
    fn flaws_that_will_never_get_a_fix_are_said() {
        let p = |waiting, never, paid| Plan {
            waiting,
            waiting_never: never,
            waiting_never_paid: paid,
            ..Default::default()
        };
        assert_eq!(never_line(&p(5, 0, false)), None);
        assert_eq!(
            never_line(&p(5, 2, false)).as_deref(),
            Some("2 d'entre elles n'en auront jamais là où leur système n'est plus suivi.")
        );
        // v0.18 : une faille peut attendre aussi sur un système suivi ; seul waiting_followed dit
        // qu'il ne reste rien à attendre
        let followed = |waiting, never, f| Plan { waiting_followed: Some(f), ..p(waiting, never, false) };
        assert_eq!(
            never_line(&followed(3, 3, 1)).as_deref(),
            Some("3 d'entre elles n'en auront jamais là où leur système n'est plus suivi.")
        );
        assert_eq!(
            never_line(&followed(3, 2, 0)).as_deref(),
            Some("Aucune n'en aura jamais : leur système n'est plus suivi.")
        );
        assert_eq!(
            never_line(&p(3, 3, true)).as_deref(),
            Some("Aucune n'en aura jamais : leur système n'est plus suivi (hors support payant).")
        );
        assert_eq!(
            never_line(&p(1, 1, false)).as_deref(),
            Some("Elle n'en aura jamais : son système n'est plus suivi.")
        );
    }

    #[test]
    fn a_gesture_says_where_in_few_words() {
        use argonis_client::model::ActionTarget;
        let t = |name: &str, nodes: usize| ActionTarget {
            name: name.into(),
            nodes: (0..nodes).map(|i| format!("n{i}")).collect(),
            ..Default::default()
        };
        let grouped = Action {
            projects: ["blog", "boutique", "notes", "wiki", "api"].map(String::from).to_vec(),
            targets: vec![t("blog", 0)],
            ..Default::default()
        };
        assert_eq!(place(&grouped).as_deref(), Some("5 projets : blog, boutique, notes +2"));
        let one = Action { title: "Mettre à jour vps1".into(), targets: vec![t("vps1", 0)], ..Default::default() };
        assert_eq!(place(&one), None, "le titre le dit déjà");
        let replicas = Action { targets: vec![t("web", 3)], ..Default::default() };
        assert_eq!(place(&replicas).as_deref(), Some("web (3 nœuds)"));
        let k3s = Action {
            project: "lab".into(),
            title: "Mettre à jour k3s".into(),
            targets: vec![t("n1", 0), t("n2", 0)],
            service: Some(ActionService { name: "k3s".into(), ..Default::default() }),
            ..Default::default()
        };
        assert_eq!(place(&k3s).as_deref(), Some("cluster lab : n1, n2"));
    }

    #[test]
    fn a_decision_says_what_and_why_or_that_it_lapsed() {
        let d = ActionDecision {
            status: "postponed".into(),
            status_label: "Reporté".into(),
            until: "2027-01-11T08:00:00Z".into(),
            note: "fenêtre de maintenance".into(),
            ..Default::default()
        };
        assert_eq!(decision_note(&d).0, "Reporté jusqu'au 11/01/2027  ·  fenêtre de maintenance");
        let lapsed = ActionDecision { lapsed: true, why: "une faille exploitée y est entrée".into(), ..d };
        assert_eq!(decision_note(&lapsed).0, "Décision « Reporté » tombée : une faille exploitée y est entrée");
        // Une décision tombée remet le geste à faire ; une qui tient le range à part
        let a = Action { relevant: Some(1), decision: Some(lapsed), ..Default::default() };
        assert!(a.useful() && !a.decided());
        // Un serveur d'avant la décision sur un geste n'envoie pas `decided` : rien à proposer
        let old: Plan = serde_json::from_str(r#"{"actions": []}"#).unwrap();
        let new: Plan = serde_json::from_str(r#"{"actions": [], "decided": 0}"#).unwrap();
        assert!(!old.decisions() && new.decisions());
        let stalled = ActionAuto { state: "stalled".into(), ..Default::default() };
        assert_eq!(auto_note(&stalled).as_deref(), Some("dernier passage inconnu"));
        assert_eq!(auto_note(&ActionAuto { state: "pending".into(), ..Default::default() }), None);
    }

    #[test]
    fn only_an_exploited_kernel_flaw_without_fix_is_said() {
        use argonis_client::model::Kernel;
        let k = |state: &str, exploited: &[&str]| Kernel {
            name: "vps2".into(),
            state: state.into(),
            exploited: exploited.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let mut p = Plan { kernels: vec![k("waiting", &[]), k("update", &["CVE-1"])], ..Default::default() };
        assert_eq!(kernel_line(&p), None, "rien à faire, ou un geste le dit déjà");
        p.kernels.push(k("waiting", &["CVE-2"]));
        assert_eq!(
            kernel_line(&p).as_deref(),
            Some("Noyau sans correctif publié, faille exploitée en vrai : vps2 (CVE-2).")
        );
        // Sur un système en fin de support, aucun noyau ne viendra
        p.kernels[2].os_ended = "Debian 11".into();
        assert_eq!(
            kernel_line(&p).as_deref(),
            Some(
                "Noyau sans correctif publié, faille exploitée en vrai : vps2 (CVE-2 ; Debian 11 plus suivi, aucun noyau ne viendra)."
            )
        );
    }

    #[test]
    fn silent_machine_says_since_when() {
        let at = argonis_client::model::rfc3339(std::time::SystemTime::now() - std::time::Duration::from_hours(75));
        let n = Node { name: "vps2".into(), last_seen: at, hint: "Relancez argonis.".into(), ..Default::default() };
        assert_eq!(silent_text(&n), "La machine vps2 n'a rien envoyé depuis 3 j. Relancez argonis.");
    }
}
