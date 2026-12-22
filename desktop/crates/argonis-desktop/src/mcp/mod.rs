//! Serveur MCP local : un assistant IA (Claude Code, Claude Desktop…) lit et traite les failles
//! des serveurs Argonis appairés sur ce poste.
//!
//! `argonis-desktop mcp` parle MCP (JSON-RPC 2.0, un message par ligne) sur l'entrée et la sortie
//! standard. Il réutilise les appairages de l'application : même fichier de profils, même clé age,
//! même TLS épinglé. Rien n'est exposé sur le réseau, il n'y a ni port ni jeton à configurer.
//! `argonis-desktop mcp install` l'inscrit auprès de Claude (`setup.rs`).
//!
//! Tout est en lecture, sauf `argonis_open_pr` (crée une PR sur GitHub : jamais sans l'accord de l'utilisateur), `argonis_settings_update` (réglages du serveur, validés par lui), `argonis_triage`, `argonis_intrusion_triage` et `argonis_intrusion_validate`, qui enregistrent une
//! décision de suivi exactement comme le dashboard (historique gardé côté serveur). Valider la
//! référence d'une machine (`argonis_intrusion_validate`) engage autant : elle exige le condensé de
//! la liste ou du lot relu, que le serveur refuse (409) si un passage l'a changé depuis ; tant
//! qu'un élément se relit seul (`single`), la machine entière ne se valide que sur `all`.

mod compact;
pub mod setup;

use crate::common::cli;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{BufRead, Write};

use argonis_client::error::ApiCode;
use argonis_client::model::DeviceStatus;
use argonis_client::{Connection, Error, Profile, ProfileStore, Selection};
use serde_json::{Map, Value, json};

use crate::common::version;

/// Versions du protocole comprises, la plus récente d'abord
const PROTOCOLS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Le mode d'emploi donné à l'assistant à la connexion (et par l'outil `argonis_guide`).
pub const INSTRUCTIONS: &str = "Argonis inventorie les paquets des machines, conteneurs Docker et pods Kubernetes \
d'un ou plusieurs serveurs, les rapproche des avis de sécurité (OSV, NVD) et classe les failles. Ce serveur MCP \
passe par Argonis Desktop : il lit les serveurs Argonis appairés sur ce poste.

Pour commencer : argonis_actions, le plan d'action, en forme compacte (un geste par ligne) ; le détail d'un \
geste (étapes, commande, liens, failles) se demande par son id (ids=[…]). Une faille n'est pas une tâche : la même mise à jour d'image \
en corrige cent. Chaque faille corrigeable y est rangée sous le geste qui la corrige (paquets de l'hôte, image \
plus récente, reconstruction sur une base à jour, dépendance directe, dépendances indirectes), les urgentes \
d'abord, avec ce qu'il corrige (fixes, before → after), les étapes et la commande. Ce qui n'a pas de correctif \
publié est compté « waiting » : rien à faire pour l'instant. relevant dit combien des failles corrigées \
concernent l'utilisateur : à zéro, le geste est de l'entretien (il ne corrige que du bruit), à présenter après \
les autres et comme tel. Une image suivie par un tag flottant (latest) est comparée au registre par son \
condensat : « Retélécharger l'image … » n'apparaît que si le tag désigne une image plus récente que celle qui \
tourne (version_check unknown : Argonis n'a pas pu comparer, ne pas affirmer qu'une version plus récente existe). \
Présentez à l'utilisateur ces gestes, pas des listes de CVE. Une machine silent porte last_error (la raison \
qu'elle a signalée) ou hint (ce que le principal en sait et quoi faire) : donnez-les. argonis_summary donne le contexte (machines silencieuses, dernière analyse, cibles sur demande), \
argonis_findings le détail des constats, argonis_history ce qui a changé (traitées, apparues, décisions, \
jour par jour : « qu'est-ce qui a été corrigé cette semaine ? »).

Vocabulaire :
- constat : un paquet vulnérable sur une cible (hôte, conteneur, pod). Il se désigne par target_id + vuln_id.
- priority (0 à 100) = CVSS × 4, +30 si exploitée (catalogue KEV de la CISA), jusqu'à +20 selon EPSS, +10 si la \
cible est exposée (port publié, domaine, service ouvert sur Internet), ±criticité de la cible. priority_level : urgent (≥ 70), haute (≥ 50), \
moyenne (≥ 30), basse.
- relevance : relevant (à examiner), unlikely (présente mais probablement hors d'atteinte), unused (code \
vulnérable non exécuté ici), avec relevance_reasons : basis « detected » (fait constaté) ou « assumed » \
(hypothèse). Le bruit est masqué par défaut, jamais supprimé : relevance=noise ou all le montre.
- stage : exposed (aucun correctif publié), upstream (corrigé en amont, à l'éditeur de l'image de livrer), \
available (version corrigée installable). impact : RCE, TAKEOVER, CLIENT, DB, LEAK, CORRUPTION, BLACKOUT, VULN.
- reach (services d'une machine, service d'un geste) : internet (ouvert sur Internet : ses failles sont \
exposées), check (écoute sur toutes les interfaces d'une machine sans adresse publique : à vérifier, sans bonus \
ni urgence), local (boucle locale ou adresse privée). Ne dites « ouvert sur Internet » ou « en public » que d'après \
reach internet, jamais d'après public seul ; sans reach (serveur plus ancien), public, à vérifier si public_unsure.
- status (suivi humain) : open, in_progress, postponed, accepted (risque accepté), false_positive. Les constats \
écartés (accepted, false_positive, report en cours) sont exclus par défaut ; dismissed=true ne montre qu'eux.

Méthode conseillée pour traiter les failles : argonis_actions → pour une action, ses failles (argonis_findings \
target=…, ou argonis_vuln) si besoin →
pour un constat, argonis_vuln (la fiche) et argonis_remediation (options, la plus adaptée marquée recommended) \
→ proposez une décision. argonis_triage l'enregistre (en cours, report, risque accepté, faux positif) : ne \
l'appelez qu'avec l'accord de l'utilisateur, avec une justification claire, gardée dans l'historique. \
Un geste entier se décide aussi (argonis_triage avec action) : il sort des urgents, reste listé avec sa \
decision, et redevient à faire dès qu'il change (faille entrée ou devenue exploitée ou urgente, cible exposée). \
Un geste expose qu'Argonis croit à tort joignable (NAT, réseau privé) se dit false_positive, avec note : \
la cible est alors « pas exposée », ses constats gardent leur statut mais perdent le bonus d'exposition. \
Les corrections elles-mêmes (mise à jour d'image, de paquet) se font hors d'Argonis, \
sauf une : quand une action a can_open_pr, argonis_open_pr ouvre la PR qui monte la version (écriture sur GitHub, \
jamais de fusion) ; les actions dont une PR est prête (ready_to_merge) sont en tête du plan : dites à l'utilisateur de les fusionner. \
Ne l'appelez qu'avec son accord.

Intrusions : en plus des failles, Argonis contrôle chaque jour les machines (hôte et instances) pour y chercher \
des signes d'une intrusion déjà en place : comptes, clés SSH, tâches planifiées, démarrage, ports et connexions \
SSH. argonis_intrusion donne l'état de chaque machine et ses signaux. Un signal a un change (rule : règle \
absolue, toujours anormale, comme un second compte root ; added, modified, removed : écart à la référence \
validée), une severity (critique, haute, moyenne, basse) et un status (open, in_progress, accepted, \
false_positive). Ne présentez jamais une machine comme propre quand argonis_intrusion la marque unverified \
(passage raté, incomplet, trop ancien ou contrôle impossible) : dites-le. Tant que la référence d'une machine \
n'est pas validée (validated=false), seules les règles absolues produisent un signal : la liste pending_entries \
est ce que la machine contient, à relire avec l'utilisateur. Sur un serveur déjà rempli, pending_lots la range en \
lots (familles : ports publiés par Docker, connexions SSH d'un compte, fichiers écrits sur place par dossier… ; \
single=true : ce qui donne un accès, à relire seul) : chaque lot se valide à part (keys et digest du lot), le reste \
attend sans empêcher la surveillance (monitored). Chaque élément y est classé : expected=true quand il \
est démontrablement d'origine (livré par un paquet et non modifié, compte système sans shell…), sinon à regarder ; \
reason dit pourquoi. Présentez d'abord les éléments à regarder (pending_review), puis le nombre d'attendus \
(pending_expected), qu'on peut résumer. Un contrôle unavailable (rien à lire sur cette machine, par exemple aucun \
journal de connexions SSH) se dit, sans rendre la machine douteuse ; un contrôle unreadable, si. Valider une référence (argonis_intrusion_validate) \
engage : ce qui est validé, attendus compris, devient « normal » et ne produira plus de signal. Avec pending_lots, \
validez lot par lot : montrez un lot à l'utilisateur (title, contains, command et ses éléments), obtenez son accord \
pour ce lot-là, puis validez avec lot (son id) et son digest. Un lot single=true (un accès : clé SSH, sudoers, \
compte…) se montre et se valide seul ; tant qu'il en reste, ne validez jamais la machine entière, sauf si \
l'utilisateur le demande pour toute la liste, ces éléments compris (all=true). Sans pending_lots (serveur plus \
ancien), montrez la liste pending_entries entière, obtenez son accord pour elle, puis validez avec le pending_digest \
lu dans la même réponse. Si le serveur répond « stale », le lot ou la liste a changé : relisez et redemandez. argonis_intrusion_triage enregistre une décision sur un signal \
(accepted sur un écart l'intègre à la référence et le clôt, donc justifiez) : seulement avec l'accord de \
l'utilisateur.

Écriture : argonis_triage, argonis_intrusion_triage, argonis_intrusion_validate, argonis_settings_update et \
argonis_open_pr changent l'état du serveur ou de GitHub. N'en appelez aucun sans l'accord explicite de \
l'utilisateur pour cet appel-là (ce qui va changer, et pourquoi) : une analyse ou une recommandation n'est pas un \
accord.

Accès limité à un dossier (v0.19) : un poste peut être appairé pour lire un seul dossier. argonis_summary porte \
alors limited_to (le dossier) et access ; seuls argonis_summary, argonis_findings, argonis_vuln, argonis_remediation \
et argonis_actions répondent, le reste (historique, intrusions, réglages, veille, toute écriture) est refusé. Dites \
« cet accès ne voit que le dossier X », jamais une panne ni un serveur injoignable, et ne réessayez pas. La fiche \
d'une faille que ce dossier n'a pas répond comme une faille inconnue : dites « absente de ce que voit cet accès ».

Quand un cluster Kubernetes n'a pas de nom, project et cluster portent son empreinte (k8s-1a2b3c4d) : dites \
project_label et cluster_name (v0.22), gardez project pour les filtres.

Plusieurs serveurs peuvent être appairés : argonis_servers les liste ; chaque outil accepte server (nom ou \
identifiant), sinon le premier serveur approuvé est utilisé. Les dates sont en RFC3339 UTC.";

/// Un outil : nom, titre, description, schéma des arguments, lecture seule ou non.
struct Tool {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    props: Value,
    required: &'static [&'static str],
    read_only: bool,
}

fn server_prop() -> (String, Value) {
    (
        "server".into(),
        json!({"type": "string", "description": "serveur Argonis (nom ou identifiant, voir argonis_servers) ; par défaut le premier approuvé"}),
    )
}

/// Les arguments d'un appel d'outil
struct Args<'a> {
    map: &'a Map<String, Value>,
    /// Le serveur demandé, sinon le premier approuvé
    server: Option<&'a str>,
}

impl Args<'_> {
    /// Un texte, sans les blancs autour ; vide s'il manque
    fn text(&self, k: &str) -> String {
        self.map.get(k).and_then(Value::as_str).map_or("", str::trim).to_owned()
    }

    fn flag(&self, k: &str) -> Option<bool> {
        self.map.get(k).and_then(Value::as_bool)
    }

    /// Un entier, donné comme nombre ou comme texte
    fn int(&self, k: &str) -> Option<i64> {
        self.map.get(k).and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
    }
}

#[expect(clippy::too_many_lines, reason = "la table des outils : une entrée déclarative par outil, sans logique")]
fn tools() -> Vec<Tool> {
    let s = |t: &str, d: &str| json!({"type": t, "description": d});
    vec![
        Tool {
            name: "argonis_guide",
            title: "Mode d'emploi",
            description: "Le mode d'emploi : comment lire les données d'Argonis (gestes, priorité, pertinence, suivi) et les serveurs appairés. Pour savoir quoi faire, c'est argonis_actions.",
            props: json!({}),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_servers",
            title: "Serveurs appairés",
            description: "Les serveurs Argonis appairés sur ce poste (nom, adresse, état de l'appairage) et celui utilisé par défaut.",
            props: json!({}),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_actions",
            title: "Plan d'action",
            description: "À appeler en premier : ce qu'il y a à faire, geste par geste, urgents d'abord. Présentez ces gestes, pas des listes de failles. Par défaut, forme compacte (un parc réel a des dizaines de gestes) : pour chaque action, id, kind, title, urgent, priority_level, fixes, exploited, relevant, targets (le nombre de cibles), et s'il y a lieu decision {status, lapsed}, auto (son état), to_check, can_open_pr, ready_to_merge, unread (ce qui n'a pas été lu) ; à la racine, les compteurs du plan (fixable, waiting, decided…) et kernels. Le détail d'un ou plusieurs gestes (étapes, commande, liens, cibles, failles, paquets, service, os, builds…) : ids=[id…] ; tout le plan détaillé : detail=true (lourd, à éviter sur un grand parc). Dans le détail, chaque action dit quoi faire et où, combien de failles elle corrige (fixes, dont exploited ; relevant : celles qui vous concernent, à zéro c'est de l'entretien, à présenter en dernier), les étapes, la commande et les liens. waiting : failles sans correctif publié, rien à faire. no_repo : aucun dépôt d'infrastructure connecté, à dire une fois (Réglages, Connecteurs), pas à chaque geste ; notes : remarques générales d'un geste, à dire une fois. series_change : la seule montée est un changement de série, à préparer à part. kind service : un service de la machine (PostgreSQL, MongoDB…) ; fixes à 0 et service.migrate : sa branche n'est plus maintenue, la migration se prépare (pas de commande). decision : le geste est décidé (en cours, reporté, risque accepté) ; tant que lapsed est faux, il n'est plus à faire : dites-le à part avec sa raison (decided les compte) ; lapsed : la décision est tombée (why), le geste est de nouveau à faire. Sans faille corrigée (fixes à 0) : expose (fermer une base ouverte sur Internet ; to_check : seulement vérifier qu'elle est joignable, pas urgent), harden (un réglage dangereux), restart (une mise à jour installée attend un redémarrage). verify : la commande qui vérifie après coup. projects : plusieurs projets reconstruits par un seul geste. auto.state pending : la machine installera seule ces correctifs, rien à faire ; stalled : ses mises à jour automatiques ne passent plus. Entretien, jamais urgent, à présenter en dernier : argonis (des machines ont une version d'Argonis en retard, command : sudo argonis update), backup (une base sans sauvegarde trouvée ; sauvegardée ailleurs, instantané de l'hébergeur par exemple : une décision accepted avec cette raison, sur accord de l'utilisateur), coverage (des nœuds d'un cluster sans Argonis). os_eol : un système que la sécurité ne suit plus (os.phase ended, ou pro pour Ubuntu Pro) ; os.waiting : ses failles qui n'auront plus de correctif, la migration est le seul geste ; waiting_never (à la racine) les compte parmi waiting ; waiting_never_paid : l'un de ces systèmes a encore un support payant (ELTS de Debian, Ubuntu Pro) : « jamais » s'entend hors de lui, à dire. waiting_followed (v0.18) : parmi waiting, celles qui attendent sur un système encore suivi ; une faille peut être des deux, le reste n'est donc pas waiting - waiting_never. unread (entretien, jamais urgent) : ce qu'Argonis n'a pas pu lire, des cibles (unread.cause_label, registry ou node, images) ou une source entière (unread.source : label, cause, failures analyses d'affilée ; failures à 0 et unread : des instances non lues) ; leurs failles sont inconnues, pas absentes : tant qu'il en reste, ne dites pas « rien à faire » mais « rien à corriger dans ce qui a été lu », en nommant ce qui ne l'a pas été. service.reach : voir le vocabulaire (internet, check, local). packages (v0.19, gestes deps) : les paquets à monter, les plus pressants d'abord : name, from → to (la version qui corrige toutes ses failles, vulns), where (le fichier copié dans l'image à remplacer, sans manifeste ni lockfile : command est alors vide), exploited ; nommez-les (« log4j-core 2.14.1 → 2.25.4 »). os_eol sans faille en attente (os.waiting à 0) : ses nouvelles failles ne sont même plus publiées, n'en voir aucune ne veut pas dire qu'il n'y en a pas. unread.source sans échec ni instance non lue (failures et unread à 0) : la source est présente mais coupée par la configuration (Docker ou k3s installés après Argonis : la commande la rallume ; Coolify non relié : ses conteneurs sont lus, sans leurs projets). v0.20 : kind version (entretien, jamais urgent, fixes à 0) : un binaire Go qui ne dit pas sa version (version.modules, binaries) ; ses failles (version.vulns, dont exploited ailleurs) sont masquées, non évaluées : ne dites ni qu'elle est touchée ni qu'elle ne l'est pas, mais comment rendre la version lisible (les étapes). kind service d'une distribution k3s ou RKE2 : la mise à jour du cluster corrige aussi ses composants (traefik, coredns) ; version_check unknown : geste non évalué, il manque une version (« Donner la version de k3s »), ses failles ne sont pas comptées. builds (rebuild, os_eol) : les images que vous construisez, par dossier (l'équipe qui la porte), avec le dépôt d'où elle l'est (repo, revision ; absent : inconnu).",
            props: json!({
                "project": s("string", "restreindre à un projet (champ project des actions)"),
                "target": s("string", "restreindre à une cible (target_id)"),
                "urgent_only": s("boolean", "seulement les actions urgentes"),
                "ids": {"type": "array", "items": {"type": "string"}, "description": "le détail de ces actions (leurs id dans la forme compacte), cherchées dans tout le plan : project, target et urgent_only n'y jouent pas"},
                "detail": s("boolean", "tout le plan détaillé, au lieu de la forme compacte (lourd)"),
            }),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_history",
            title: "Historique",
            description: "Ce qui a changé d'une analyse à l'autre (la page Historique du dashboard) : failles traitées (fixed : mise à jour, to_version = version installée ; removed : paquet retiré ; gone : cible retirée ; withdrawn : avis révisé), apparues (new) et décisions de suivi (triage : status, note). Bilans today / week / month ({new, resolved, fixed, gone, triaged, urgent}), les 30 derniers jours (days, seulement avec days=true ; un jour sans open n'a pas été relevé), failles ouvertes, délai médian de correction (median_fix_hours) et le journal, le plus récent d'abord : groups[], une ligne par cause (serveur v0.22 : noyau mis à jour, image reconstruite, dépendance montée, décision, geste accompli, PR, intrusion ; count constats, targets cibles), ou events[], une ligne par constat, avec detail=true ou un serveur plus ancien. Failles pertinentes seulement, sauf noise. Pour répondre à « qu'est-ce qui a été corrigé cette semaine ? », « qu'est-ce qui est arrivé hier ? », « est-ce que ça s'améliore ? ».",
            props: json!({
                "kind": s("string", "resolved (toutes les disparitions), new, triage ou other (gestes, PR, intrusions, serveur v0.22) ; vide : tout"),
                "period": s("string", "1, 7 (par défaut), 30, 90 (serveur v0.22) ou all (jours)"),
                "day": s("string", "un jour précis, AAAA-MM-JJ (heure du serveur) ; l'emporte sur period"),
                "target": s("string", "restreindre à une cible (target_id)"),
                "vuln": s("string", "une faille (OSV, GHSA ou CVE) ; ce filtre et les suivants : serveur v0.22"),
                "query": s("string", "recherche : faille, paquet, cible, projet, justification"),
                "severity": s("string", "CRITICAL, HIGH, MEDIUM, LOW ou UNKNOWN"),
                "kev": s("boolean", "seulement les failles exploitées"),
                "node": s("string", "une machine"),
                "project": s("string", "un projet"),
                "package": s("string", "un paquet"),
                "days": s("boolean", "ajouter la courbe des 30 derniers jours"),
                "detail": s("boolean", "une ligne par constat (events), au lieu d'une par cause"),
                "noise": s("boolean", "compter aussi le bruit (failles probablement hors d'atteinte ou non utilisées)"),
                "limit": s("integer", "lignes du journal, 30 par défaut, 500 au plus"),
                "offset": s("integer", "lignes à sauter (pagination ; more dit s'il en reste)"),
            }),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_summary",
            title: "Vue d'ensemble",
            description: "Le contexte d'un serveur : compteurs par sévérité (bruts et pertinents), urgentes, exploitées, nouvelles sur 24 h / 7 j, cibles les plus menacées (top_risks), machines (silencieuses, versions), dernière analyse. Les cibles sont comptées (targets_total) ; pour les lister, par pages : targets=true, ou un filtre node, project, query. Le détail d'une cible, services compris : argonis_target. Ce qu'il y a à faire : argonis_actions.",
            props: json!({
                "targets": s("boolean", "lister aussi les cibles, par pages"),
                "node": s("string", "cibles d'une machine"),
                "project": s("string", "cibles d'un projet"),
                "query": s("string", "cibles dont l'identifiant, le nom, l'application ou le projet contient ce texte"),
                "limit": s("integer", "cibles par page, 50 par défaut, 200 au plus"),
                "offset": s("integer", "cibles à sauter (next_offset de la page précédente)"),
            }),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_findings",
            title: "Failles priorisées",
            description: "Le détail des constats (paquet vulnérable sur une cible), du plus prioritaire au moins prioritaire, avec filtres. Par défaut : pertinents seulement, non écartés, 20 au plus. Pour dire quoi faire, servez-vous d'argonis_actions : une faille n'est pas une tâche ; cet outil sert à détailler les failles d'un geste (target=…) ou à répondre à une question précise. versions : les versions du même paquet réunies sur une ligne (count et la pagination comptent les constats d'avant ce regroupement) ; cves_total : la liste cves est coupée, argonis_vuln l'a entière. fix_available : un correctif est publié, il n'est pas installé ici (alert_status « patchée » dit la même chose, jamais « déjà corrigé »). binaries : les paquets réellement installés quand ils diffèrent du paquet source (« qemu », installé : « qemu-utils »). v0.20 : path, par où arrive une dépendance npm (« strapi > vite ») ; suggested {status, note}, la décision qu'Argonis propose sur un fait constaté (à proposer, jamais à enregistrer sans accord) ; raisons version_unknown (version non déterminée : non évaluée, ni touchée ni sûre), other_libc (faille propre à musl, cible en glibc), dev_server_not_started (serveur de dev jamais lancé), no_context (seulement KEV ou EPSS, rien ne la rend atteignable ici : haute, pas urgente).",
            props: json!({
                "priority": s("string", "niveau minimal : urgent, haute ou moyenne"),
                "severity": s("string", "CRITICAL, HIGH, MEDIUM, LOW ou UNKNOWN"),
                "target": s("string", "identifiant de cible (target_id, voir argonis_summary)"),
                "project": s("string", "projet (champ project des cibles)"),
                "query": s("string", "recherche libre : CVE, identifiant, paquet, résumé"),
                "kev": s("boolean", "seulement les failles exploitées en conditions réelles (KEV)"),
                "fixable": s("boolean", "seulement celles qui ont une version corrigée"),
                "dismissed": s("boolean", "seulement les constats écartés par un humain"),
                "relevance": s("string", "relevant (défaut), noise (unlikely + unused), unlikely, unused ou all"),
                "limit": s("integer", "nombre maximal, 20 par défaut, 200 au plus"),
                "offset": s("integer", "pagination : constats à sauter"),
            }),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_target",
            title: "Détail d'une cible",
            description: "Une cible (hôte, conteneur, pod : image, ports publics, application Coolify, projet ; pour une machine, ses services) en un coup d'œil : constats par pertinence et par gravité, paquets vulnérables (priorité max, version corrigée) et les 15 constats pertinents les plus prioritaires. Ses gestes : argonis_actions target=….",
            props: json!({"target": s("string", "target_id, ou nom de la cible / de son application")}),
            required: &["target"],
            read_only: true,
        },
        Tool {
            name: "argonis_vuln",
            title: "Fiche d'une faille",
            description: "La fiche d'une faille (résumé, détails, gravité, CVE, références) et toutes les cibles touchées. Identifiant OSV, GHSA ou CVE.",
            props: json!({"id": s("string", "identifiant de la faille (vuln_id d'un constat)")}),
            required: &["id"],
            read_only: true,
        },
        Tool {
            name: "argonis_remediation",
            title: "Options de remédiation",
            description: "Pour un constat (cible + faille) : étape du cycle de vie, rôle de la cible, coupure tolérée, et options (mettre à jour, contourner, réduire l'exposition, couper, reporter, non concerné), la plus adaptée marquée recommended, avec le statut de suivi à enregistrer si on la retient.",
            props: json!({
                "target": s("string", "target_id du constat"),
                "vuln": s("string", "vuln_id du constat"),
            }),
            required: &["target", "vuln"],
            read_only: true,
        },
        Tool {
            name: "argonis_announcements",
            title: "Veille",
            description: "Les annonces des flux de veille (RSS, Atom), les plus récentes d'abord, avec les paquets ou images de l'inventaire qu'elles citent.",
            props: json!({
                "matched": s("boolean", "seulement celles qui citent l'inventaire (vrai par défaut)"),
                "limit": s("integer", "20 par défaut"),
            }),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_settings",
            title: "Réglages du serveur",
            description: "Les réglages effectifs du serveur (alertes, connecteurs, analyses, veille) et l'état de ses mises à jour. Sans section : la liste des sections et leurs clés ; avec section, ses valeurs. Jamais de secret. connector_test.repos[].missing : droits qui manquent au jeton sur un dépôt ; repo_catalog : les dépôts que le jeton GitHub peut lire (demandez-le avec argonis_settings_update repo_catalog).",
            props: json!({"section": s("string", "une section (alerts, connectors, scan… ou connector_test, repo_catalog, update), une clé de réglage, ou all")}),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_settings_update",
            title: "Modifier les réglages du serveur",
            description: "ÉCRIT SUR LE SERVEUR : modifie les réglages du serveur Argonis, comme la page Paramètres (appliqués sans redémarrage, validés avant d'être enregistrés : rien n'est écrit si une valeur est refusée). set : {clé: valeur} avec les clés vues dans argonis_settings. Une liste (connectors.repos, connectors.repo_map, origin.own_images, watch.feeds…) se donne en texte, une ligne par élément, et REMPLACE la liste entière : relisez la liste avec argonis_settings et renvoyez-la complète. Dépôts : connectors.repos, une ligne « nom=https://github.com/org/depot.git@branche » ou « github:organisation/* » ; connectors.github_token, jeton GitHub en lecture seule (secret : jamais relu, jamais affiché, ne le répétez pas) ; connectors.repo_map, lignes « dépôt:préfixe=motif » ; connectors.pr_interval (1h, 5m au moins, off). clear : clés à remettre à la valeur du serveur. test_connector : demande le test des dépôts (résultat sous une dizaine de secondes dans connector_test d'argonis_settings). repo_catalog : demande la liste des dépôts que le jeton peut lire (repo_catalog d'argonis_settings) ; pour en surveiller un, ajoutez « nom=https://github.com/full_name.git@branch » à connectors.repos. N'appelez cet outil qu'après l'accord explicite de l'utilisateur pour ces valeurs-là, jamais de votre propre initiative ; ne passez jamais un secret que l'utilisateur ne vous a pas donné dans cette conversation.",
            props: json!({
                "set": {"type": "object", "description": "réglages à enregistrer : clé → valeur (texte ; une ligne par élément pour une liste)", "additionalProperties": {"type": "string"}},
                "clear": {"type": "array", "items": {"type": "string"}, "description": "clés à remettre à la valeur du serveur"},
                "test_connector": s("boolean", "demander le test du connecteur de dépôts après l'enregistrement"),
                "repo_catalog": s("boolean", "demander la liste des dépôts que le jeton GitHub peut lire"),
            }),
            required: &[],
            read_only: false,
        },
        Tool {
            name: "argonis_open_pr",
            title: "Ouvrir une PR de mise à jour",
            description: "CRÉE UNE PR SUR GITHUB (écriture) : monte une seule ligne de version déclarée dans un dépôt d'infrastructure, pour une action de argonis_actions qui a can_open_pr à vrai (aucune PR de Renovate n'existe pour cette ligne). Demandez d'abord l'accord de l'utilisateur, en lui disant quelle action, quel dépôt et quel fichier : n'appelez jamais cet outil de votre propre initiative. Argonis crée une branche argonis/…, y commite cette seule ligne et ouvre une PR dont le corps dit ce qui a changé et pourquoi (failles corrigées, priorité) ; il ne fusionne jamais, n'écrit jamais sur la branche principale et ne rouvre pas une PR déjà ouverte pour la même ligne et la même version. action = id de l'action ; repo et file = champs de l'élément de declared[] à monter. Exige que l'utilisateur ait activé « Ouvrir des PR depuis Argonis » et donné un jeton GitHub d'écriture (Contents et Pull requests en lecture et écriture) dans les réglages ; sinon le serveur répond pourquoi. Le résultat (lien de la PR, ou raison du refus) est attendu une trentaine de secondes ; s'il est encore pending, relisez-le plus tard avec argonis_actions ids=[action].",
            props: json!({
                "action": s("string", "id de l'action (argonis_actions)"),
                "repo": s("string", "declared[].repo de la ligne à monter"),
                "file": s("string", "declared[].file de la ligne à monter"),
            }),
            required: &["action", "repo", "file"],
            read_only: false,
        },
        Tool {
            name: "argonis_triage",
            title: "Enregistrer une décision",
            description: "ÉCRIT SUR LE SERVEUR : change le suivi d'un constat, comme le dashboard : open (à traiter), in_progress (en cours), postponed (report, avec until ou days), accepted (risque accepté) ou false_positive. accepted et false_positive exigent une note qui justifie. Un constat accepté, faux positif ou reporté sort des listes et des alertes. Avec group=true, la même décision vaut pour tous les constats de cette faille sur ce paquet (toutes versions) dans le projet de la cible : la réponse dit count (constats décidés) et targets ; montrez d'abord ce groupe à l'utilisateur. Quand un constat porte suggested (Argonis le range hors d'atteinte sur un fait constaté), proposez cette décision et sa note telles quelles, sans les enregistrer avant l'accord. Avec action (l'id d'une action de argonis_actions) au lieu de target et vuln, décide du geste entier : in_progress, postponed, accepted (avec note) ou open pour retirer la décision ; le geste sort des urgents et des alertes, reste listé (decision dans le plan), et la décision tombe d'elle-même dès qu'une faille y entre, qu'une de ses failles devient exploitée ou urgente, qu'une cible devient exposée ou qu'il devient urgent. Sur un geste expose (aucune faille propre), false_positive avec note dit que la cible n'est pas exposée : ses constats gardent leur statut mais perdent le bonus d'exposition et la raison exposed ; la décision tombe si un port s'ajoute ou qu'une adresse publique apparaît. N'appelez cet outil qu'après l'accord explicite de l'utilisateur pour cette décision-là (constat ou geste, statut, justification), jamais de votre propre initiative.",
            props: json!({
                "target": s("string", "target_id du constat"),
                "vuln": s("string", "vuln_id du constat"),
                "action": s("string", "id d'une action du plan : décide du geste entier (à la place de target et vuln)"),
                "group": s("boolean", "avec target et vuln : la même décision pour tous les constats de cette faille sur ce paquet dans le projet (serveur v0.20 et suivants)"),
                "status": {"type": "string", "enum": ["open", "in_progress", "postponed", "accepted", "false_positive"]},
                "note": s("string", "justification, gardée dans l'historique"),
                "until": s("string", "fin du report : AAAA-MM-JJ ou RFC3339"),
                "days": s("integer", "fin du report en jours (à la place de until)"),
            }),
            required: &["status"],
            read_only: false,
        },
        Tool {
            name: "argonis_intrusion",
            title: "Contrôles d'intrusion",
            description: "Les contrôles d'intrusion : par machine, le dernier passage, la référence (validated ; pending_entries classés expected ou à regarder, avec reason ; pending_review / pending_expected les comptent ; program (v0.21), sur un port, le programme qui l'écoute, aussi sur pending_lots et les signaux : nommez-le avec le port), les contrôles impossibles (unreadable) ou indisponibles ici (unavailable), et unverified (le motif quand on ne peut pas dire la machine propre) ; state : watch, unverified, pending (référence à valider), monitored (v0.18 : surveillée, des éléments attendent encore la relecture ; un état inconnu se lit pending), healthy, et fleet.summary la phrase du parc ; uncontrolled (v0.20) : un secondaire dont aucun passage n'est arrivé, et pourquoi (à dire tel quel, la machine n'est pas vérifiée) ; un signal de clé illisible:<chemin> est un fichier que le contrôle ne peut pas lire (lien en boucle, trop gros), une règle haute comme une autre ; puis les signaux, du plus grave au moins grave. Ne dites jamais « propre » d'une machine unverified. Un signal critique ou haut encore open (personne ne s'en occupe) passe avant toute faille : dites-le en premier, en une phrase (« Une clé SSH inconnue sur root de srv-a »), comme le titre de l'Aperçu du dashboard.",
            props: json!({
                "node": s("string", "une machine (nom vu dans nodes) ; vide : toutes"),
                "closed": s("boolean", "inclure aussi les signaux clos (acceptés, faux positifs)"),
                "min_severity": s("string", "gravité minimale des signaux : critique, haute, moyenne ou basse"),
            }),
            required: &[],
            read_only: true,
        },
        Tool {
            name: "argonis_intrusion_triage",
            title: "Décision sur un signal d'intrusion",
            description: "ÉCRIT SUR LE SERVEUR : enregistre une décision sur un signal d'intrusion (id vu dans argonis_intrusion) : open (rouvrir), in_progress (en cours), accepted (risque accepté : sur un écart, l'intègre à la référence et le clôt) ou false_positive. accepted et false_positive exigent une note qui justifie. N'appelez cet outil qu'après l'accord explicite de l'utilisateur pour cette décision-là, jamais de votre propre initiative ; il ne valide pas la référence d'une machine.",
            props: json!({
                "id": s("integer", "identifiant du signal"),
                "status": {"type": "string", "enum": ["open", "in_progress", "accepted", "false_positive"]},
                "note": s("string", "justification, gardée dans l'historique"),
            }),
            required: &["id", "status"],
            read_only: false,
        },
        Tool {
            name: "argonis_intrusion_validate",
            title: "Valider la référence d'une machine",
            description: "ÉCRIT SUR LE SERVEUR : valide la référence en attente d'une machine : tout ce que contient pending_entries devient normal et ne produira plus de signal. Les attendus (expected) en font partie. Ne l'appelez qu'après avoir montré cette liste à l'utilisateur (à regarder d'abord, attendus au moins comptés) et obtenu son accord pour elle ; passez le pending_digest de la même réponse d'argonis_intrusion. Avec lot (l'id d'un lot de pending_lots) et le digest de ce lot, ne valide que lui, après l'avoir montré et obtenu l'accord pour ce lot-là : le reste attend, la machine est surveillée. Tant qu'un lot single=true reste, la machine entière n'est validée qu'avec all=true, sur demande de l'utilisateur pour toute la liste. Si un passage a changé le lot ou la liste depuis, le serveur refuse (stale) : relisez avec l'utilisateur. On peut aussi laisser des éléments de côté (serveur v0.20) : except (tout sauf ces keys de pending_entries, par exemple deux ports à fermer d'abord) ou only (exactement ces keys), avec le pending_digest de la liste (jamais le digest d'un lot) ; montrez à l'utilisateur ce qui sera validé et ce qui restera de côté, et obtenez son accord pour cette sélection-là. Les éléments de côté attendent et signalent s'ils changent (pending dans la réponse). except qui laisse passer un élément single=true (accès : clé SSH, sudoers, compte) demande all=true, comme la liste entière. Un serveur plus ancien ne sait pas faire : rien n'est validé, il le dit.",
            props: json!({
                "node": s("string", "la machine (nom vu dans argonis_intrusion)"),
                "digest": s("string", "le digest du lot relu, ou le pending_digest de la liste entière, tel quel"),
                "lot": s("string", "l'id d'un lot de pending_lots, relu avec l'utilisateur ; vide : toute la liste"),
                "keys": {"type": "array", "items": {"type": "string"}, "description": "à la place de lot : les keys d'un lot, telles quelles"},
                "all": s("boolean", "toute la liste alors que des lots single=true restent : seulement si l'utilisateur l'a demandé pour la liste entière"),
                "except": {"type": "array", "items": {"type": "string"}, "description": "toute la liste relue sauf ces keys de pending_entries, laissées de côté (digest : le pending_digest)"},
                "only": {"type": "array", "items": {"type": "string"}, "description": "exactement ces keys de pending_entries (digest : le pending_digest)"},
            }),
            required: &["node", "digest"],
            read_only: false,
        },
    ]
}

/// Les cibles demandées à `argonis_summary` ; un filtre les liste d'office
fn target_page(a: &Args<'_>) -> compact::TargetPage {
    let size = |k: &str, default: usize| a.int(k).and_then(|n| usize::try_from(n).ok()).unwrap_or(default);
    let (node, project, query) = (a.text("node"), a.text("project"), a.text("query"));
    compact::TargetPage {
        show: a.flag("targets") == Some(true) || !(node.is_empty() && project.is_empty() && query.is_empty()),
        node,
        project,
        query,
        limit: size("limit", 50).clamp(1, 200),
        offset: size("offset", 0),
    }
}

/// Les formulaires sont pour une interface : l'assistant n'a besoin que des valeurs.
fn brief_settings(v: &mut Value) {
    if let Some(fields) = v.get_mut("fields").and_then(Value::as_array_mut) {
        for f in fields.iter_mut() {
            if let Some(o) = f.as_object_mut() {
                o.retain(|k, _| {
                    matches!(k.as_str(), "key" | "group" | "label" | "value" | "set" | "source" | "secret" | "hosts")
                });
            }
        }
    }
}

fn tool_json(t: &Tool) -> Value {
    let mut props = t.props.as_object().cloned().unwrap_or_default();
    if !matches!(t.name, "argonis_guide" | "argonis_servers") {
        let (k, v) = server_prop();
        props.insert(k, v);
    }
    json!({
        "name": t.name,
        "title": t.title,
        "description": t.description,
        "inputSchema": {"type": "object", "properties": props, "required": t.required, "additionalProperties": false},
        "annotations": {
            "title": t.title,
            "readOnlyHint": t.read_only,
            // Remplacer une liste de réglages, ou rendre « normal » tout ce que contient une
            // machine, ne se défait pas d'un simple appel inverse
            "destructiveHint": matches!(t.name, "argonis_settings_update" | "argonis_intrusion_validate"),
            // Une PR de plus à chaque appel, sur GitHub
            "idempotentHint": t.name != "argonis_open_pr",
            "openWorldHint": t.name == "argonis_open_pr",
        },
    })
}

/// Les serveurs appairés et leurs sessions ouvertes.
pub struct Hub {
    store: ProfileStore,
    conns: HashMap<String, Connection>,
    /// Combien de fois relire le résultat d'une ouverture de PR, et l'attente entre deux lectures
    open_pr_polls: u32,
    open_pr_wait: std::time::Duration,
}

/// L'erreur d'un outil, montrée telle quelle à l'assistant.
type Fail = String;

impl Hub {
    pub fn new(store: ProfileStore) -> Self {
        Self { store, conns: HashMap::new(), open_pr_polls: 7, open_pr_wait: std::time::Duration::from_secs(5) }
    }

    fn profiles(&self) -> Result<Vec<Profile>, Fail> {
        let all =
            self.store.load().map_err(|e| format!("profils illisibles ({}) : {e}", self.store.path().display()))?;
        if all.is_empty() {
            return Err(format!(
                "Aucun serveur Argonis n'est appairé sur ce poste ({}). Ouvrez Argonis Desktop et appairez un \
                 serveur (bouton « Appairer », QR code ou lien argonis:// du dashboard), puis réessayez.",
                self.store.path().display()
            ));
        }
        Ok(all)
    }

    fn pick(&self, server: Option<&str>) -> Result<Profile, Fail> {
        let all = self.profiles()?;
        let wanted = server.map(str::trim).filter(|s| !s.is_empty());
        let Some(w) = wanted else {
            return all
                .iter()
                .find(|p| p.status == DeviceStatus::Approved)
                .or_else(|| all.first())
                .cloned()
                .ok_or_else(|| "aucun serveur appairé".to_owned());
        };
        let lw = w.to_lowercase();
        all.iter()
            .find(|p| p.device_id == w || p.label().to_lowercase() == lw || p.name.to_lowercase() == lw)
            .or_else(|| all.iter().find(|p| p.label().to_lowercase().contains(&lw) || p.url.contains(w)))
            .cloned()
            .ok_or_else(|| {
                let names: Vec<&str> = all.iter().map(Profile::label).collect();
                format!("serveur inconnu : {w:?} (appairés : {})", names.join(", "))
            })
    }

    fn conn(&mut self, server: Option<&str>) -> Result<(String, &mut Connection), Fail> {
        let p = self.pick(server)?;
        let c = match self.conns.entry(p.device_id.clone()) {
            Entry::Occupied(o) => o.into_mut(),
            Entry::Vacant(v) => v.insert(Connection::open(&p).map_err(|e| explain(&p, &e))?),
        };
        Ok((p.label().to_owned(), c))
    }

    /// Une lecture, avec le nom du serveur ajouté à la réponse. Une session perdue est rouverte une fois.
    fn read(&mut self, server: Option<&str>, path: &[&str], query: &[(&str, String)]) -> Result<Value, Fail> {
        let (p, r) = self.fetch(server, path, query)?;
        r.map_err(|e| explain(&p, &e))
    }

    /// Une lecture dont l'appelant veut l'erreur du serveur : Err pour un serveur qu'on ne peut
    /// pas joindre, la réponse d'erreur sinon, avec le profil lu.
    fn fetch(
        &mut self,
        server: Option<&str>,
        path: &[&str],
        query: &[(&str, String)],
    ) -> Result<(Profile, Result<Value, Error>), Fail> {
        let p = self.pick(server)?;
        let (label, c) = self.conn(server)?;
        let r = c.get_json(path, query).map(|mut v| {
            if let Some(o) = v.as_object_mut() {
                o.insert("server".into(), Value::String(label));
            }
            v
        });
        if let Err(e) = &r {
            // Un appareil limité à un dossier garde sa session : la route lui est fermée, rien
            // n'est en panne (ni nouvel essai ni déconnexion). Une faille ou une cible inconnue non plus.
            if e.limited_folder().is_none() && e.api_code() != Some(&ApiCode::NotFound) {
                self.conns.remove(&p.device_id);
            }
        }
        Ok((p, r))
    }

    /// Exécute un outil ; Err est une erreur d'outil (isError), pas de protocole.
    pub fn call(&mut self, name: &str, args: &Map<String, Value>) -> Result<Value, Fail> {
        let a = Args { map: args, server: args.get("server").and_then(Value::as_str) };
        match name {
            "argonis_guide" => Ok(self.tool_guide()),
            "argonis_servers" => self.servers(),
            "argonis_summary" => self.tool_summary(&a),
            "argonis_actions" => self.tool_actions(&a),
            "argonis_history" => self.tool_history(&a),
            "argonis_findings" => self.tool_findings(&a),
            "argonis_target" => self.tool_target(&a),
            "argonis_vuln" => self.tool_vuln(&a),
            "argonis_remediation" => self.tool_remediation(&a),
            "argonis_announcements" => self.tool_announcements(&a),
            "argonis_settings" => self.tool_settings(&a),
            "argonis_open_pr" => self.tool_open_pr(&a),
            "argonis_settings_update" => self.tool_settings_update(&a),
            "argonis_triage" => self.tool_triage(&a),
            "argonis_intrusion" => self.tool_intrusion(&a),
            "argonis_intrusion_triage" => self.tool_intrusion_triage(&a),
            "argonis_intrusion_validate" => self.tool_intrusion_validate(&a),
            _ => Err(format!("outil inconnu : {name}")),
        }
    }

    fn tool_guide(&self) -> Value {
        let servers = self.servers().unwrap_or_else(|e| json!({"error": e}));
        json!({"guide": INSTRUCTIONS, "servers": servers})
    }

    fn tool_summary(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let mut v = self.read(a.server, &["api", "v1", "summary"], &[])?;
        compact::summary(&mut v, &target_page(a));
        // Ce client ne demande jamais de dossier : un dossier dans la réponse est celui de l'appareil
        let folder = v.get("folder").and_then(Value::as_str).filter(|f| !f.is_empty()).map(str::to_owned);
        if let (Some(f), Some(o)) = (folder, v.as_object_mut()) {
            o.insert("limited_to".into(), Value::String(f.clone()));
            o.insert(
                "access".into(),
                Value::String(format!(
                    "Cet accès ne voit que le dossier {f}, en lecture : ni machines (nodes vide), ni analyses (last_scan absent), \
                     ni historique, intrusions, réglages ou écriture. Ne dites pas qu'aucune analyse n'a eu lieu."
                )),
            );
        }
        Ok(v)
    }

    fn tool_actions(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        // Des gestes nommés se lisent dans tout le plan : un filtre (projet, cible, urgence) les
        // ferait passer pour disparus
        let ids: Vec<String> = match a.map.get("ids").or_else(|| a.map.get("id")) {
            Some(Value::Array(xs)) => xs.iter().filter_map(Value::as_str).map(|x| x.trim().to_owned()).collect(),
            Some(Value::String(x)) => vec![x.trim().to_owned()],
            _ => Vec::new(),
        };
        let mut q: Vec<(&str, String)> = Vec::new();
        for k in ["project", "target"] {
            let v = a.text(k);
            if !v.is_empty() && ids.is_empty() {
                q.push((k, v));
            }
        }
        let mut v = self.read(a.server, &["api", "v1", "actions"], &q).map_err(|e| {
            if e.contains("404") {
                format!("{e} : ce serveur Argonis ne calcule pas encore le plan d'action ; mettez-le à jour, ou utilisez argonis_findings")
            } else {
                e
            }
        })?;
        if let Some(acts) = v.get_mut("actions").and_then(Value::as_array_mut) {
            // Un geste d'entretien n'est jamais urgent, quoi que dise le serveur
            for x in acts.iter_mut().filter(|x| {
                matches!(x["kind"].as_str(), Some("argonis" | "backup" | "coverage" | "unread" | "version"))
            }) {
                x["urgent"] = Value::Bool(false);
            }
            if a.flag("urgent_only") == Some(true) && ids.is_empty() {
                acts.retain(|x| x.get("urgent").and_then(Value::as_bool) == Some(true));
            }
        }
        if !ids.is_empty() {
            return Ok(chosen_actions(v, &ids));
        }
        if a.flag("detail") != Some(true) {
            compact_plan(&mut v);
        }
        Ok(v)
    }

    fn tool_history(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let mut q: Vec<(&str, String)> = Vec::new();
        for (arg, key) in [
            ("kind", "kind"),
            ("period", "period"),
            ("day", "day"),
            ("target", "target"),
            ("vuln", "vuln"),
            ("query", "q"),
            ("severity", "severity"),
            ("node", "node"),
            ("project", "project"),
            ("package", "package"),
        ] {
            let v = a.text(arg);
            if !v.is_empty() {
                q.push((key, v));
            }
        }
        for k in ["noise", "kev"] {
            if a.flag(k) == Some(true) {
                q.push((k, "1".into()));
            }
        }
        // Une ligne par cause (serveur v0.22) ; un serveur plus ancien l'ignore et rend events
        if a.flag("detail") != Some(true) {
            q.push(("group", "1".into()));
        }
        let uint = |k: &str| a.map.get(k).and_then(Value::as_u64);
        q.push(("limit", uint("limit").unwrap_or(30).clamp(1, 500).to_string()));
        if let Some(o) = uint("offset") {
            q.push(("offset", o.to_string()));
        }
        let mut v = self.read(a.server, &["api", "v1", "history"], &q).map_err(|e| {
            if e.contains("404") {
                format!("{e} : ce serveur Argonis ne tient pas encore d'historique ; mettez-le à jour")
            } else {
                e
            }
        })?;
        compact::history(&mut v, a.flag("days") == Some(true));
        Ok(v)
    }

    fn tool_findings(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let mut q: Vec<(&str, String)> = Vec::new();
        for (arg, key) in [("priority", "priority"), ("target", "target"), ("project", "project"), ("query", "q")] {
            let v = a.text(arg);
            if !v.is_empty() {
                q.push((key, v));
            }
        }
        let sev = a.text("severity").to_uppercase();
        if !sev.is_empty() {
            q.push(("severity", sev));
        }
        for k in ["kev", "fixable", "dismissed"] {
            if a.flag(k) == Some(true) {
                q.push((k, "1".into()));
            }
        }
        let rel = a.text("relevance");
        q.push(("relevance", if rel.is_empty() { "relevant".into() } else { rel }));
        let limit = a.int("limit").unwrap_or(20).clamp(1, 200);
        let offset = a.int("offset").unwrap_or(0).max(0);
        q.push(("limit", limit.to_string()));
        if offset > 0 {
            q.push(("offset", offset.to_string()));
        }
        let mut v = self.read(a.server, &["api", "v1", "findings"], &q)?;
        let n = v.get("findings").and_then(Value::as_array).map_or(0, Vec::len);
        if let Some(o) = v.as_object_mut() {
            o.insert("count".into(), json!(n));
            if usize::try_from(limit).is_ok_and(|l| l == n) {
                o.insert("next_offset".into(), json!(offset + limit));
            }
        }
        compact::findings(&mut v);
        Ok(v)
    }

    fn tool_target(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let want = a.text("target");
        if want.is_empty() {
            return Err("target est requis".into());
        }
        let sum = self.read(a.server, &["api", "v1", "summary"], &[])?;
        let targets = sum.get("targets").and_then(Value::as_array).cloned().unwrap_or_default();
        let lw = want.to_lowercase();
        let field = |t: &Value, k: &str| t.get(k).and_then(Value::as_str).unwrap_or("").to_lowercase();
        let coolify = |t: &Value| t.pointer("/coolify/name").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let found = targets
            .iter()
            .find(|t| field(t, "id") == lw)
            .or_else(|| targets.iter().find(|t| field(t, "name") == lw || coolify(t) == lw))
            .or_else(|| targets.iter().find(|t| field(t, "name").contains(&lw) || coolify(t).contains(&lw)))
            .cloned()
            .ok_or_else(|| format!("cible inconnue : {want:?} (argonis_summary query=… la cherche)"))?;
        let id = found.get("id").and_then(Value::as_str).unwrap_or("").to_owned();
        let q = [("target", id.clone()), ("relevance", "all".into()), ("limit", "2000".into())];
        let fs = self.read(a.server, &["api", "v1", "findings"], &q)?;
        let all = fs.get("findings").and_then(Value::as_array).cloned().unwrap_or_default();
        let mut out = target_digest(&all);
        if let Some(o) = out.as_object_mut() {
            o.insert("server".into(), sum.get("server").cloned().unwrap_or(Value::Null));
            o.insert("target".into(), found);
            o.insert(
                "more".into(),
                json!(format!("constats complets : argonis_findings avec target={id:?} (relevance=all pour le bruit)")),
            );
        }
        Ok(out)
    }

    fn tool_vuln(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let id = a.text("id");
        if id.is_empty() {
            return Err("id est requis".into());
        }
        let (p, r) = self.fetch(a.server, &["api", "v1", "vulns", &id], &[])?;
        match r {
            Err(e) if e.api_code() == Some(&ApiCode::NotFound) => Err(self.vuln_missing(a.server, &p, &id)),
            Err(e) => Err(explain(&p, &e)),
            Ok(mut v) => {
                compact::findings(&mut v);
                Ok(v)
            }
        }
    }

    /// Une fiche absente (404) : un accès limité à un dossier ne voit pas les failles des autres
    /// dossiers et le serveur répond alors comme pour une faille inconnue (v0.19). La synthèse
    /// dit si l'accès est limité.
    fn vuln_missing(&mut self, server: Option<&str>, p: &Profile, id: &str) -> Fail {
        let folder = self
            .fetch(server, &["api", "v1", "summary"], &[])
            .ok()
            .and_then(|(_, r)| r.ok())
            .and_then(|v| v.get("folder").and_then(Value::as_str).filter(|f| !f.is_empty()).map(str::to_owned));
        let Some(f) = folder else {
            return format!("{} : faille {id} inconnue de ce serveur (identifiant OSV, GHSA ou CVE).", p.label());
        };
        format!(
            "{} : faille {id} absente de ce que voit cet accès (dossier {f}). Elle n'y figure pas, ni dans son historique ; \
             cet accès ne dit pas si elle existe ailleurs sur le serveur. Dites-le ainsi, sans conclure qu'elle est inconnue.",
            p.label()
        )
    }

    fn tool_remediation(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let (t, v) = (a.text("target"), a.text("vuln"));
        if t.is_empty() || v.is_empty() {
            return Err("target et vuln sont requis".into());
        }
        self.read(a.server, &["api", "v1", "remediation"], &[("target", t), ("vuln", v)])
    }

    fn tool_announcements(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let mut q = vec![("limit", a.int("limit").unwrap_or(20).clamp(1, 200).to_string())];
        if a.flag("matched") != Some(false) {
            q.push(("matched", "1".into()));
        }
        self.read(a.server, &["api", "v1", "announcements"], &q)
    }

    fn tool_settings(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let mut v = self.read(a.server, &["api", "v1", "settings"], &[])?;
        brief_settings(&mut v);
        compact::settings(&mut v, &a.text("section"))?;
        Ok(v)
    }

    fn tool_open_pr(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let (action, repo, file) = (a.text("action"), a.text("repo"), a.text("file"));
        if action.is_empty() || repo.is_empty() || file.is_empty() {
            return Err("action, repo et file sont requis (voir declared[] dans argonis_actions ids=[action])".into());
        }
        let (polls, wait) = (self.open_pr_polls, self.open_pr_wait);
        let p = self.pick(a.server)?;
        let (label, c) = self.conn(a.server)?;
        let accepted = match c
            .post_json(&["api", "v1", "actions", "open-pr"], &json!({"action": action, "repo": repo, "file": file}))
        {
            Ok(v) => v,
            Err(e @ Error::Api { status: 404 | 405, .. }) if e.api_code() != Some(&ApiCode::NotFound) => {
                return Err(format!(
                    "{} : ce serveur Argonis ne sait pas encore ouvrir de PR ; mettez-le à jour.",
                    explain(&p, &e)
                ));
            }
            Err(e) => return Err(explain(&p, &e)),
        };
        let name = accepted.get("name").and_then(Value::as_str).unwrap_or("").to_owned();
        // Le collecteur prend la demande sous ~10 s : on attend un peu le résultat.
        let mut result = json!({"state": "pending"});
        for i in 0..polls {
            if i > 0 {
                std::thread::sleep(wait);
            }
            match c.get_json(
                &["api", "v1", "actions", "open-pr"],
                &[("repo", repo.clone()), ("file", file.clone()), ("name", name.clone())],
            ) {
                Ok(v) => {
                    let done = v.get("state").and_then(Value::as_str) != Some("pending");
                    result = v;
                    if done {
                        break;
                    }
                }
                Err(e) => return Err(explain(&p, &e)),
            }
        }
        Ok(json!({"server": label, "requested": accepted, "result": result}))
    }

    fn tool_settings_update(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let set = a.map.get("set").and_then(Value::as_object).cloned().unwrap_or_default();
        let clear: Vec<Value> = a.map.get("clear").and_then(Value::as_array).cloned().unwrap_or_default();
        let test = a.flag("test_connector") == Some(true);
        let catalog = a.flag("repo_catalog") == Some(true);
        if set.is_empty() && clear.is_empty() && !test && !catalog {
            return Err("set, clear, test_connector ou repo_catalog est requis".into());
        }
        if let Some((k, _)) = set.iter().find(|(_, v)| !v.is_string()) {
            return Err(format!("{k} : la valeur doit être du texte (une ligne par élément pour une liste)"));
        }
        if clear.iter().any(|k| !k.is_string()) {
            return Err("clear : une liste de clés (texte)".into());
        }
        let p = self.pick(a.server)?;
        let (label, c) = self.conn(a.server)?;
        let mut out = json!({"server": label});
        if !set.is_empty() || !clear.is_empty() {
            match c.patch_json(&["api", "v1", "settings"], &json!({"set": set, "clear": clear})) {
                Ok(mut v) => {
                    brief_settings(&mut v);
                    put(&mut out, "settings", v);
                }
                Err(e @ Error::Api { status: 404 | 405, .. }) => {
                    return Err(format!(
                        "{} : ce serveur Argonis ne sait pas encore modifier ses réglages ; mettez-le à jour.",
                        explain(&p, &e)
                    ));
                }
                Err(e) => return Err(explain(&p, &e)),
            }
        }
        if test {
            match c.post_json(&["api", "v1", "settings", "test-connector"], &json!({})) {
                Ok(v) => put(&mut out, "connector_test_requested", v),
                Err(e @ Error::Api { status: 404 | 405, .. }) => {
                    return Err(format!(
                        "{} : ce serveur n'a pas le test du connecteur de dépôts (v0.6.0 au moins) ; mettez-le à jour.",
                        explain(&p, &e)
                    ));
                }
                Err(e) => return Err(explain(&p, &e)),
            }
        }
        if catalog {
            match c.post_json(&["api", "v1", "settings", "repo-catalog"], &json!({})) {
                Ok(v) => put(&mut out, "repo_catalog_requested", v),
                Err(e @ Error::Api { status: 404 | 405, .. }) => {
                    return Err(format!(
                        "{} : ce serveur ne sait pas encore lister les dépôts du jeton (v0.12 au moins) ; mettez-le à jour.",
                        explain(&p, &e)
                    ));
                }
                Err(e) => return Err(explain(&p, &e)),
            }
        }
        Ok(out)
    }

    fn tool_triage(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let (target, vuln, st, action) = (a.text("target"), a.text("vuln"), a.text("status"), a.text("action"));
        if st.is_empty() || (action.is_empty() && (target.is_empty() || vuln.is_empty())) {
            return Err("status est requis, avec target et vuln (un constat) ou action (un geste entier)".into());
        }
        let mut until = a.text("until");
        if until.is_empty()
            && let Some(days) = a.int("days")
        {
            let at = std::time::SystemTime::now()
                + std::time::Duration::from_secs(days.clamp(1, 3650).unsigned_abs() * 86_400);
            until = argonis_client::model::rfc3339(at);
        }
        let group = action.is_empty() && a.flag("group") == Some(true);
        let (path, body): (&[&str], Value) = if action.is_empty() {
            let mut body =
                json!({"target_id": target, "vuln_id": vuln, "status": st, "note": a.text("note"), "until": until});
            if let Some(o) = body.as_object_mut().filter(|_| group) {
                o.insert("group".into(), Value::Bool(true));
            }
            (&["api", "v1", "triage"], body)
        } else {
            (
                &["api", "v1", "actions", "decision"],
                json!({"action_id": action, "status": st, "note": a.text("note"), "until": until}),
            )
        };
        let p = self.pick(a.server)?;
        let (label, c) = self.conn(a.server)?;
        match c.post_json(path, &body) {
            Ok(mut out) => {
                if let Some(o) = out.as_object_mut() {
                    o.insert("server".into(), Value::String(label));
                    // Un serveur d'avant la v0.20 ignore group : il n'a décidé que ce constat.
                    if group && !o.contains_key("count") {
                        o.insert(
                            "warning".into(),
                            Value::String(
                                "ce serveur Argonis ne connaît pas encore la décision groupée : seul ce constat est décidé ; mettez-le à jour".into(),
                            ),
                        );
                    }
                }
                Ok(out)
            }
            Err(e @ Error::Api { status: 404 | 405, .. }) if !e.to_string().contains("inconnu") => Err(format!(
                "{} : ce serveur Argonis ne connaît pas encore les décisions depuis l'appareil ; mettez-le à jour (Réglages → Mises à jour du serveur).",
                explain(&p, &e)
            )),
            Err(e) => Err(explain(&p, &e)),
        }
    }

    fn tool_intrusion(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let mut q: Vec<(&str, String)> = Vec::new();
        if !a.text("node").is_empty() {
            q.push(("node", a.text("node")));
        }
        if a.flag("closed") == Some(true) {
            q.push(("closed", "1".into()));
        }
        let min = if a.text("min_severity").is_empty() { 4 } else { severity_rank(&a.text("min_severity")) };
        let mut v = self.read(a.server, &["api", "v1", "intrusion"], &q).map_err(|e| {
            if e.contains("404") {
                format!("{e} : ce serveur Argonis n'a pas encore les contrôles d'intrusion ; mettez-le à jour")
            } else {
                e
            }
        })?;
        mark_unverified(&mut v);
        compact::intrusion(&mut v);
        if let Some(a) = v.get_mut("signals").and_then(Value::as_array_mut) {
            let rank = |g: &Value| severity_rank(g.get("severity").and_then(Value::as_str).unwrap_or(""));
            a.retain(|g| rank(g) <= min);
            a.sort_by_key(rank);
        }
        Ok(v)
    }

    fn tool_intrusion_triage(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let (st, note) = (a.text("status"), a.text("note"));
        let Some(id) = a.int("id").filter(|i| *i > 0) else {
            return Err("id est requis (voir argonis_intrusion)".into());
        };
        if !["open", "in_progress", "accepted", "false_positive"].contains(&st.as_str()) {
            return Err("status : open, in_progress, accepted ou false_positive".into());
        }
        if matches!(st.as_str(), "accepted" | "false_positive") && note.is_empty() {
            return Err("accepted et false_positive exigent une note qui justifie la décision".into());
        }
        let p = self.pick(a.server)?;
        let (label, c) = self.conn(a.server)?;
        match c.intrusion_triage(id, &st, &note) {
            Ok(mut out) => {
                if let Some(o) = out.as_object_mut() {
                    o.insert("server".into(), Value::String(label));
                }
                Ok(out)
            }
            Err(e @ Error::Api { status: 404 | 405, .. }) => Err(format!(
                "{} : ce serveur Argonis n'a pas encore les contrôles d'intrusion ; mettez-le à jour.",
                explain(&p, &e)
            )),
            Err(e) => Err(explain(&p, &e)),
        }
    }

    fn tool_intrusion_validate(&mut self, a: &Args<'_>) -> Result<Value, Fail> {
        let (node, digest) = (a.text("node"), a.text("digest"));
        if node.is_empty() || digest.is_empty() {
            return Err(
                "node et digest sont requis : le pending_digest de la liste relue (voir argonis_intrusion)".into()
            );
        }
        // Un sélecteur mal formé ne retombe jamais sur la liste entière : il est refusé
        let (keys, only, except) = (key_list(a, "keys")?, key_list(a, "only")?, key_list(a, "except")?);
        if a.map.get("lot").is_some_and(|l| !l.is_null() && !l.is_string()) {
            return Err("lot est l'id d'un lot de pending_lots, en texte".into());
        }
        let lot = a.text("lot");
        if !lot.is_empty() && keys.is_some() {
            return Err("lot ou keys, pas les deux : lot suffit (l'id d'un lot de pending_lots)".into());
        }
        if only.is_some() || except.is_some() {
            if only.is_some() && except.is_some() || !lot.is_empty() || keys.is_some() {
                return Err(
                    "only, except, lot et keys s'excluent : une sélection porte sur la liste entière relue".into()
                );
            }
            let selection = only.map_or_else(|| Selection::Except(except.unwrap_or_default()), Selection::Only);
            return self.validate_selection(a, &node, &digest, &selection);
        }
        let mut keys = keys.unwrap_or_default();
        if keys.is_empty() {
            // Un lot nommé, ou la machine entière : les lots du serveur, tels qu'il les voit
            // maintenant (un lot changé depuis la relecture, le digest le refuse)
            let lots = self.pending_lots(a.server, &node)?;
            if lot.is_empty() {
                whole_allowed(&lots, a.flag("all") == Some(true))?;
            } else {
                keys = lot_keys(&lots, &lot)?;
            }
        }
        let p = self.pick(a.server)?;
        let (label, c) = self.conn(a.server)?;
        let res = if keys.is_empty() {
            c.intrusion_validate(&node, &digest)
        } else {
            c.intrusion_validate_lot(&node, &keys, &digest)
        };
        match res {
            Ok(mut out) => {
                if let Some(o) = out.as_object_mut() {
                    o.insert("server".into(), Value::String(label));
                }
                Ok(out)
            }
            Err(e @ Error::Api { status: 409, .. }) => Err(format!(
                "{} : la référence a changé depuis la liste relue ; rappelez argonis_intrusion, montrez la nouvelle liste à l'utilisateur et redemandez son accord.",
                explain(&p, &e)
            )),
            Err(e @ Error::Api { status: 404 | 405, .. }) => Err(format!(
                "{} : ce serveur Argonis n'a pas encore les contrôles d'intrusion ; mettez-le à jour.",
                explain(&p, &e)
            )),
            Err(e) => Err(explain(&p, &e)),
        }
    }

    /// Une sélection dans la liste relue (v0.20) : `only`, ou toute la liste sauf `except`.
    /// Un `except` qui laisse passer un accès à relire seul (lot `single`) demande `all`, comme
    /// la liste entière ; le client sonde le serveur et n'envoie rien à un serveur plus ancien.
    fn validate_selection(
        &mut self,
        a: &Args<'_>,
        node: &str,
        digest: &str,
        selection: &Selection,
    ) -> Result<Value, Fail> {
        if let Selection::Except(except) = selection {
            let lots = self.pending_lots(a.server, node)?;
            let passing: Vec<Value> = lots
                .into_iter()
                .filter(|l| l["keys"].as_array().is_some_and(|k| k.iter().any(|k| !except.iter().any(|x| k == x))))
                .collect();
            whole_allowed(&passing, a.flag("all") == Some(true))?;
        }
        let p = self.pick(a.server)?;
        let (label, c) = self.conn(a.server)?;
        match c.intrusion_validate_selection(node, digest, selection) {
            Ok(mut out) => {
                if let Some(o) = out.as_object_mut() {
                    o.insert("server".into(), Value::String(label));
                    if let Selection::Except(except) = selection {
                        o.insert("left_aside".into(), json!(except));
                    }
                }
                Ok(out)
            }
            Err(e @ Error::Api { status: 409, .. }) => Err(format!(
                "{} : la liste a changé depuis sa relecture, rien n'est validé ; rappelez argonis_intrusion, montrez la nouvelle liste et la sélection à l'utilisateur et redemandez son accord.",
                explain(&p, &e)
            )),
            Err(e @ Error::Unsupported(_)) => Err(format!("{} : {e}", p.label())),
            Err(e) => Err(explain(&p, &e)),
        }
    }

    /// Les lots de la référence en attente de `node` (vide : un serveur qui ne range pas en
    /// lots, ou rien à valider)
    fn pending_lots(&mut self, server: Option<&str>, node: &str) -> Result<Vec<Value>, Fail> {
        let v = self.read(server, &["api", "v1", "intrusion"], &[("node", node.to_owned())])?;
        let n = v.get("nodes").and_then(Value::as_array).and_then(|ns| ns.iter().find(|n| n["node"] == node));
        let Some(n) = n else {
            return Err(format!("machine inconnue : {node} (voir argonis_intrusion)"));
        };
        Ok(n.get("pending_lots").and_then(Value::as_array).cloned().unwrap_or_default())
    }

    fn servers(&self) -> Result<Value, Fail> {
        let all = self.profiles()?;
        let default = self.pick(None).ok().map(|p| p.device_id);
        let list: Vec<Value> = all
            .iter()
            .map(|p| {
                json!({
                    "name": p.label(),
                    "instance": p.name,
                    "id": p.device_id,
                    "url": p.url,
                    "status": p.status,
                    "device_name": p.device_name,
                    "paired_at": p.paired_at,
                    "default": Some(&p.device_id) == default.as_ref(),
                })
            })
            .collect();
        Ok(json!({"servers": list}))
    }
}

/// Une liste de clés (`keys`, `only`, `except`) : None si le champ manque ; une chaîne seule
/// vaut une liste d'une clé. Présent mais sans clé (liste vide, chaîne vide, autre type), il est
/// refusé : retomber sur la liste entière validerait ce que l'utilisateur voulait garder de côté.
fn key_list(a: &Args<'_>, k: &str) -> Result<Option<Vec<String>>, Fail> {
    let bad = || {
        format!(
            "{k} : une ou plusieurs keys de pending_entries (texte, ou liste de textes non vides) ; rien n'est validé"
        )
    };
    let keys: Vec<String> = match a.map.get(k) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(x)) => vec![x.trim().to_owned()],
        Some(Value::Array(xs)) => {
            xs.iter().map(|x| x.as_str().map(|x| x.trim().to_owned()).ok_or_else(bad)).collect::<Result<_, _>>()?
        }
        Some(_) => return Err(bad()),
    };
    if keys.is_empty() || keys.iter().any(String::is_empty) {
        return Err(bad());
    }
    Ok(Some(keys))
}

/// La machine entière ne se valide pas d'un geste tant que des éléments se relisent un par un
/// (`single`) : seulement sur l'accord explicite de l'utilisateur pour toute la liste (`all`)
fn whole_allowed(lots: &[Value], all: bool) -> Result<(), Fail> {
    let singles: Vec<&str> = lots.iter().filter(|l| l["single"] == true).filter_map(|l| l["title"].as_str()).collect();
    if singles.is_empty() || all {
        return Ok(());
    }
    Err(format!(
        "{} {} un par un ({}) : validez lot par lot (lot et son digest), chacun montré à l'utilisateur et accepté. \
         Toute la machine d'un coup seulement avec all=true, si l'utilisateur l'a demandé pour la liste entière, ces éléments compris.",
        singles.len(),
        if singles.len() > 1 { "éléments se relisent" } else { "élément se relit" },
        singles.join(" ; ")
    ))
}

/// Les clés d'un lot nommé, telles que le serveur les donne
fn lot_keys(lots: &[Value], id: &str) -> Result<Vec<String>, Fail> {
    let Some(l) = lots.iter().find(|l| l["id"] == id) else {
        return Err(format!(
            "lot inconnu ou déjà validé : {id} ; rappelez argonis_intrusion et relisez pending_lots avec l'utilisateur"
        ));
    };
    let keys: Vec<String> = l["keys"]
        .as_array()
        .map(|k| {
            k.iter().filter_map(Value::as_str).map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned).collect()
        })
        .unwrap_or_default();
    // Un lot sans clé ne retombe jamais sur la liste entière
    if keys.is_empty() {
        return Err(format!("le lot {id} ne nomme aucun élément : rien n'est validé ; rappelez argonis_intrusion"));
    }
    Ok(keys)
}

/// Du plus grave (0) au moins grave ; une gravité inconnue passe après les autres
fn severity_rank(s: &str) -> u8 {
    match s.to_lowercase().as_str() {
        "critique" => 0,
        "haute" => 1,
        "moyenne" => 2,
        "basse" => 3,
        _ => 4,
    }
}

/// Ajoute à chaque machine `unverified` : le motif pour lequel on ne peut pas la dire propre, ou
/// faux. Un assistant lit ce champ plutôt que de recompter les dates et les contrôles impossibles.
fn mark_unverified(report: &mut Value) {
    let now = std::time::SystemTime::now();
    let Some(nodes) = report.get_mut("nodes").and_then(Value::as_array_mut) else { return };
    for n in nodes {
        let reason = serde_json::from_value::<argonis_client::model::IntrusionNode>(n.clone())
            .map_or_else(|_| Some("état illisible".into()), |node| crate::common::intrusion::unverified(&node, now));
        if let Some(o) = n.as_object_mut() {
            o.insert("unverified".into(), reason.map_or(Value::Bool(false), Value::String));
        }
    }
}

/// Les champs d'un constat utiles pour survoler une cible
const BRIEF: [&str; 13] = [
    "package",
    "version",
    "vuln_id",
    "severity",
    "priority",
    "priority_level",
    "relevance",
    "kev",
    "fixed",
    "stage",
    "impact",
    "status",
    "summary",
];

/// Une cible en un coup d'œil : compteurs, paquets vulnérables, constats les plus prioritaires.
/// Une cible réelle peut porter des milliers de constats : tous les renvoyer noierait l'assistant.
fn target_digest(all: &[Value]) -> Value {
    let str_of = |f: &Value, k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let prio = |f: &Value| f.get("priority").and_then(Value::as_i64).unwrap_or(0);
    let mut by_relevance: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut by_severity: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    // paquet@version → (constats pertinents, priorité max, version corrigée, kev)
    let mut packages: HashMap<String, (u64, i64, String, bool)> = HashMap::new();
    for f in all {
        let rel = str_of(f, "relevance");
        *by_relevance.entry(if rel.is_empty() { "relevant".into() } else { rel.clone() }).or_default() += 1;
        if rel.is_empty() || rel == "relevant" {
            *by_severity.entry(str_of(f, "severity")).or_default() += 1;
            let e = packages.entry(format!("{}@{}", str_of(f, "package"), str_of(f, "version"))).or_default();
            e.0 += 1;
            e.1 = e.1.max(prio(f));
            if e.2.is_empty() {
                e.2 = str_of(f, "fixed");
            }
            e.3 |= f.get("kev").and_then(Value::as_bool).unwrap_or(false);
        }
    }
    let mut pk: Vec<_> = packages.into_iter().collect();
    pk.sort_by(|a, b| b.1.1.cmp(&a.1.1).then(b.1.0.cmp(&a.1.0)));
    let packages: Vec<Value> = pk
        .iter()
        .take(30)
        .map(|(k, (n, p, fixed, kev))| json!({"package": k, "relevant": n, "max_priority": p, "fixed": fixed, "kev": kev}))
        .collect();
    let top: Vec<Value> = all
        .iter()
        .filter(|f| matches!(str_of(f, "relevance").as_str(), "" | "relevant"))
        .take(15)
        .map(|f| {
            let mut o = Map::new();
            for k in BRIEF {
                if let Some(v) = f.get(k) {
                    let v = match (k, v.as_str()) {
                        ("summary", Some(t)) if t.chars().count() > 140 => {
                            json!(format!("{}…", t.chars().take(140).collect::<String>()))
                        }
                        _ => v.clone(),
                    };
                    o.insert(k.into(), v);
                }
            }
            Value::Object(o)
        })
        .collect();
    json!({
        "findings_total": all.len(),
        "by_relevance": by_relevance,
        "relevant_by_severity": by_severity,
        "vulnerable_packages": {"count": pk.len(), "top": packages},
        "top_findings": top,
    })
}

/// Une erreur du client, en une phrase que l'assistant peut relayer.
/// Le plan en forme compacte : une ligne par geste, ce qu'il faut pour le présenter et le choisir.
/// Un parc réel (96 gestes) donnait 205 000 caractères : le détail se demande par identifiant.
fn compact_plan(v: &mut Value) {
    let Some(acts) = v.get_mut("actions").and_then(Value::as_array_mut) else { return };
    for x in acts.iter_mut() {
        *x = compact_action(x);
    }
    if let Some(o) = v.as_object_mut() {
        o.insert(
            "detail_hint".into(),
            Value::String(
                "forme compacte : argonis_actions ids=[id…] donne les étapes, la commande, les liens, les cibles et les failles d'un geste"
                    .into(),
            ),
        );
    }
}

/// Une action réduite à son titre, son genre, son urgence, ses cibles comptées et ce qu'elle corrige,
/// plus ce qui change la façon de la dire (décision, mises à jour automatiques, PR, source non lue).
fn compact_action(x: &Value) -> Value {
    let mut o = Map::new();
    for k in ["id", "kind", "title", "urgent", "priority_level", "fixes", "exploited", "relevant"] {
        if let Some(v) = x.get(k).filter(|v| !v.is_null()) {
            o.insert(k.into(), v.clone());
        }
    }
    let targets = x.get("targets").and_then(Value::as_array).map_or(0, Vec::len);
    o.insert("targets".into(), json!(targets));
    for k in ["to_check", "can_open_pr", "ready_to_merge"] {
        if x.get(k).and_then(Value::as_bool) == Some(true) {
            o.insert(k.into(), Value::Bool(true));
        }
    }
    if let Some(d) = x.get("decision").filter(|d| d.is_object()) {
        o.insert("decision".into(), json!({"status": d["status"], "lapsed": d["lapsed"].as_bool().unwrap_or(false)}));
    }
    if let Some(st) = x.pointer("/auto/state").and_then(Value::as_str) {
        o.insert("auto".into(), Value::String(st.to_owned()));
    }
    let unread = x.pointer("/unread/source/label").or_else(|| x.pointer("/unread/cause_label")).and_then(Value::as_str);
    if let Some(u) = unread.filter(|u| !u.is_empty()) {
        o.insert("unread".into(), Value::String(u.to_owned()));
    }
    Value::Object(o)
}

/// Le détail des actions demandées, dans leur ordre ; `missing` nomme celles qui ne sont plus dans
/// le plan. Les compteurs de la racine restent, `kernels` part (il est dans la forme compacte).
fn chosen_actions(mut v: Value, ids: &[String]) -> Value {
    let all = v.get_mut("actions").and_then(Value::as_array_mut).map(std::mem::take).unwrap_or_default();
    let mut found = Vec::new();
    let mut missing = Vec::new();
    for id in ids {
        match all.iter().find(|x| x["id"].as_str() == Some(id.as_str())) {
            Some(x) => found.push(x.clone()),
            None => missing.push(Value::String(id.clone())),
        }
    }
    if let Some(o) = v.as_object_mut() {
        o.remove("kernels");
        o.insert("actions".into(), Value::Array(found));
        if !missing.is_empty() {
            o.insert("missing".into(), Value::Array(missing));
        }
    }
    v
}

fn explain(p: &Profile, e: &Error) -> String {
    use argonis_client::error::ApiCode;
    if let Some(folder) = e.limited_folder() {
        let seen = if folder.is_empty() { "un seul dossier".to_owned() } else { format!("le dossier {folder}") };
        return format!(
            "{} : cet accès ne voit que {seen}. Cette fonction couvre toute la flotte ou modifie le serveur : elle demande \
             un accès complet. Ce n'est ni une panne ni un serveur injoignable ; dites-le ainsi à l'utilisateur, sans réessayer.",
            p.label()
        );
    }
    let hint = match e.api_code() {
        Some(ApiCode::Pending) => " (appareil en attente : confirmez-le dans le dashboard Argonis)",
        Some(ApiCode::Revoked | ApiCode::Rejected) => " (appairez à nouveau ce poste depuis Argonis Desktop)",
        _ if matches!(e, Error::Transport(_)) => " (serveur injoignable : réseau, VPN ou adresse ?)",
        _ => "",
    };
    format!("{} : {e}{hint}", p.label())
}

/// Sert MCP sur `input` / `output` jusqu'à la fin de l'entrée.
pub fn serve(hub: &mut Hub, input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(Value::Array(batch)) => {
                let out: Vec<Value> = batch.iter().filter_map(|m| handle(hub, m)).collect();
                (!out.is_empty()).then_some(Value::Array(out))
            }
            Ok(msg) => handle(hub, &msg),
            Err(e) => Some(error(&Value::Null, -32700, &format!("JSON illisible : {e}"))),
        };
        if let Some(r) = reply {
            serde_json::to_writer(&mut output, &r)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
    Ok(())
}

/// Ajoute `k` à un objet JSON
fn put(out: &mut Value, k: &str, v: Value) {
    if let Some(o) = out.as_object_mut() {
        o.insert(k.to_owned(), v);
    }
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Répond à un message ; None pour une notification ou une réponse.
fn handle(hub: &mut Hub, msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id").cloned()?; // une notification n'attend rien
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let ok = |result: Value| Some(json!({"jsonrpc": "2.0", "id": id.clone(), "result": result}));
    match method {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
            let protocol = PROTOCOLS.iter().find(|v| **v == asked).copied().unwrap_or(PROTOCOLS[1]);
            ok(json!({
                "protocolVersion": protocol,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "argonis", "title": "Argonis", "version": version::VERSION},
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => ok(json!({})),
        "tools/list" => ok(json!({"tools": tools().iter().map(tool_json).collect::<Vec<_>>()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if !tools().iter().any(|t| t.name == name) {
                return Some(error(&id, -32602, &format!("outil inconnu : {name}")));
            }
            let args = params.get("arguments").and_then(Value::as_object).cloned().unwrap_or_default();
            match hub.call(name, &args) {
                Ok(v) => ok(json!({
                    "content": [{"type": "text", "text": v.to_string()}],
                    "structuredContent": v,
                    "isError": false,
                })),
                Err(e) => ok(json!({"content": [{"type": "text", "text": e}], "isError": true})),
            }
        }
        "resources/list" => ok(json!({"resources": []})),
        "resources/templates/list" => ok(json!({"resourceTemplates": []})),
        "prompts/list" => ok(json!({"prompts": []})),
        _ => Some(error(&id, -32601, &format!("méthode inconnue : {method}"))),
    }
}

/// `argonis-desktop mcp [--demo]` : sert sur l'entrée et la sortie standard.
pub fn run(store: ProfileStore, demo: bool) -> i32 {
    // La démonstration : un faux serveur local et un appairage jetable, pour essayer sans principal
    let (_srv, store) = if demo {
        match demo_store() {
            Ok((s, st)) => (Some(s), st),
            Err(e) => {
                cli::err(format_args!("démonstration impossible : {e}"));
                return 1;
            }
        }
    } else {
        (None, store)
    };
    let mut hub = Hub::new(store);
    let stdin = std::io::stdin();
    match serve(&mut hub, stdin.lock(), std::io::stdout().lock()) {
        Ok(()) => 0,
        Err(e) => {
            cli::err(format_args!("argonis mcp : {e}"));
            1
        }
    }
}

fn demo_store() -> Result<(argonis_client::mock::MockServer, ProfileStore), String> {
    // Un fichier par appel : plusieurs démonstrations peuvent tourner ensemble (tests)
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let srv = argonis_client::mock::MockServer::start("Démo Argonis").map_err(|e| e.to_string())?;
    srv.set_auto_approve(true);
    let now = argonis_client::model::rfc3339(std::time::SystemTime::now());
    let p = argonis_client::Client::pair(&srv.pairing_link().map_err(|e| e.to_string())?, "démo MCP", &now)
        .map_err(|e| e.to_string())?;
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file = format!("argonis-mcp-demo-{}-{n}.json", std::process::id());
    let store = ProfileStore::new(std::env::temp_dir().join(file));
    store.save(&[p]).map_err(|e| e.to_string())?;
    Ok((srv, store))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(lines: &[Value]) -> Vec<Value> {
        session_with(lines, |_| {})
    }

    /// Une session sur un faux serveur préparé par `setup` (un appareil limité, par exemple)
    fn session_with(lines: &[Value], setup: impl Fn(&argonis_client::mock::MockServer)) -> Vec<Value> {
        let (srv, store) = demo_store().unwrap();
        setup(&srv);
        let mut hub = Hub::new(store);
        let input: String = lines.iter().map(|l| l.to_string() + "\n").collect();
        let mut out = Vec::new();
        serve(&mut hub, input.as_bytes(), &mut out).unwrap();
        drop(srv);
        String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn call(id: u32, name: &str, args: Value) -> Value {
        let mut msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": name}});
        msg["params"]["arguments"] = args;
        msg
    }

    fn result(r: &Value) -> &Value {
        assert_eq!(r["result"]["isError"], false, "{r}");
        &r["result"]["structuredContent"]
    }

    #[test]
    fn handshake_and_tools() {
        let out = session(&[
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "nope"}),
        ]);
        assert_eq!(out.len(), 3, "la notification n'a pas de réponse");
        assert_eq!(out[0]["result"]["protocolVersion"], "2025-06-18");
        assert!(out[0]["result"]["instructions"].as_str().unwrap().contains("argonis_summary"));
        let tools = out[1]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 17);
        let triage = tools.iter().find(|t| t["name"] == "argonis_triage").unwrap();
        assert_eq!(triage["annotations"]["readOnlyHint"], false);
        assert!(triage["inputSchema"]["properties"]["server"].is_object());
        assert_eq!(out[2]["error"]["code"], -32601);
    }

    #[test]
    fn open_pr_is_a_guarded_write_tool() {
        let out = session(&[
            call(1, "argonis_actions", json!({})),
            call(2, "argonis_open_pr", json!({})),
            call(3, "argonis_open_pr", json!({"action": "inconnue", "repo": "infra", "file": "a.yaml"})),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
        ]);
        let tools = out[3]["result"]["tools"].as_array().unwrap();
        let t = tools.iter().find(|t| t["name"] == "argonis_open_pr").unwrap();
        assert_eq!(t["annotations"]["readOnlyHint"], false, "outil d'écriture");
        let d = t["description"].as_str().unwrap();
        assert!(
            d.contains("CRÉE UNE PR SUR GITHUB")
                && d.contains("accord de l'utilisateur")
                && d.contains("ne fusionne jamais")
        );
        assert_eq!(out[1]["result"]["isError"], true, "action, repo et file requis");
        assert_eq!(out[2]["result"]["isError"], true, "le refus du serveur est remonté");
        assert!(out[2].to_string().contains("rechargez"));
        let id = result(&out[0])["actions"][0]["id"].as_str().unwrap().to_owned();
        let ok = session(&[call(1, "argonis_open_pr", json!({"action": id, "repo": "infra", "file": "a.yaml"}))]);
        let r = result(&ok[0]);
        assert_eq!(r["requested"]["requested"], true);
        assert_eq!(r["result"]["state"], "ok");
        assert_eq!(r["result"]["url"], "https://github.com/demo/infra/pull/1");
    }

    #[test]
    fn settings_update_writes_and_never_echoes_a_secret() {
        let out = session(&[
            call(1, "argonis_settings_update", json!({})),
            call(2, "argonis_settings_update", json!({"set": {"connectors.repos": 3}})),
            call(
                3,
                "argonis_settings_update",
                json!({"set": {"connectors.repos": "infra=https://github.com/o/infra.git@main", "connectors.github_token": "ghp_SECRET-TOKEN"}, "test_connector": true}),
            ),
            call(4, "argonis_settings_update", json!({"set": {"connectors.pr_interval": "10s"}})),
            call(5, "argonis_settings_update", json!({"repo_catalog": true})),
        ]);
        assert_eq!(out[0]["result"]["isError"], true, "sans rien à faire : refusé");
        assert_eq!(out[1]["result"]["isError"], true, "valeur non textuelle : refusée");
        let ok = result(&out[2]);
        assert_eq!(ok["connector_test_requested"]["requested"], true);
        let fields = ok["settings"]["fields"].as_array().unwrap();
        assert!(fields.iter().any(|f| f["key"] == "connectors.repos"));
        assert!(!out[2].to_string().contains("ghp_SECRET-TOKEN"), "le secret ne revient jamais");
        assert_eq!(out[3]["result"]["isError"], true, "le refus du serveur est remonté");
        assert!(out[3].to_string().contains("au moins 5 minutes"));
        assert_eq!(
            result(&out[4])["repo_catalog_requested"]["requested"],
            true,
            "la liste des dépôts se demande seule"
        );
    }

    #[test]
    fn a_folder_device_reads_its_folder_and_says_so() {
        let out = session_with(
            &[
                call(1, "argonis_summary", json!({})),
                call(2, "argonis_history", json!({})),
                call(3, "argonis_intrusion", json!({})),
                call(4, "argonis_actions", json!({})),
                call(5, "argonis_vuln", json!({"id": "DEMO-autre-dossier"})),
                call(6, "argonis_vuln", json!({"id": "DEMO-2026-0001"})),
            ],
            |srv| srv.limit_all("clients"),
        );
        let s = result(&out[0]);
        assert_eq!(s["limited_to"], "clients");
        assert!(s["access"].as_str().unwrap().contains("Ne dites pas qu'aucune analyse"));
        assert!(!s["access"].as_str().unwrap().contains("  "), "une seule espace entre les mots");
        for refused in &out[1..3] {
            assert_eq!(refused["result"]["isError"], true);
            let text = refused["result"]["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("cet accès ne voit que le dossier clients"), "{text}");
            assert!(!text.contains("injoignable :"), "pas une panne : {text}");
            assert!(!text.contains("  "), "une seule espace entre les mots : {text}");
        }
        // La session tient : le plan se lit encore après les refus
        assert!(result(&out[3])["actions"].is_array());
        // v0.19 : une faille hors du dossier répond 404, comme une inconnue ; le MCP le dit sans
        // conclure qu'elle n'existe pas, et la session tient
        assert_eq!(out[4]["result"]["isError"], true);
        let absent = out[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(absent.contains("absente de ce que voit cet accès (dossier clients)"), "{absent}");
        assert!(!absent.contains("  "), "une seule espace entre les mots : {absent}");
        assert_eq!(result(&out[5])["id"], "DEMO-2026-0001");
    }

    #[test]
    fn long_lists_come_on_demand() {
        let out = session(&[
            call(1, "argonis_history", json!({"period": "all"})),
            call(2, "argonis_summary", json!({})),
            call(3, "argonis_summary", json!({"targets": true, "limit": 1})),
        ]);
        assert!(result(&out[0]).get("days").is_none(), "la courbe seulement sur demande");
        assert!(result(&out[1]).get("targets").is_none(), "cibles seulement comptées");
        let page = result(&out[2]);
        assert_eq!((page["targets"].as_array().unwrap().len(), &page["next_offset"]), (1, &json!(1)));
        assert!(page["targets_total"].as_u64().unwrap() > 1);
    }

    #[test]
    fn read_and_decide() {
        let out = session(&[
            call(1, "argonis_servers", json!({})),
            call(2, "argonis_summary", json!({})),
            call(3, "argonis_findings", json!({"limit": 2})),
            call(4, "argonis_target", json!({"target": "blog"})),
            call(5, "argonis_vuln", json!({"id": "DEMO-2026-0001"})),
            call(6, "argonis_announcements", json!({})),
            call(7, "argonis_findings", json!({"severity": "critical", "limit": 50})),
            call(8, "argonis_vuln", json!({"id": "DEMO-inconnue"})),
            call(9, "argonis_summary", json!({"server": "ailleurs"})),
            call(10, "argonis_actions", json!({"detail": true})),
            call(11, "argonis_actions", json!({"urgent_only": true})),
            call(12, "argonis_history", json!({"period": "all", "kind": "resolved", "detail": true})),
        ]);
        let hist = result(&out[11]);
        assert!(hist["week"]["resolved"].as_u64().unwrap() > 0);
        let evs = hist["events"].as_array().unwrap();
        assert!(!evs.is_empty() && evs.iter().all(|e| e["kind"] != "new" && e["kind"] != "triage"));
        let plan = result(&out[9]);
        assert!(plan["fixable"].as_u64().unwrap() > 0);
        let urgent = result(&out[10])["actions"].as_array().unwrap();
        assert!(!urgent.is_empty() && urgent.iter().all(|a| a["urgent"] == true));
        assert!(urgent.len() < plan["actions"].as_array().unwrap().len());
        // Une source non lue : relayée avec son nom, jamais urgente ; le reste de l'attente (v0.18)
        let acts = plan["actions"].as_array().unwrap();
        let src = acts.iter().find(|a| a["kind"] == "unread").unwrap();
        assert_eq!(
            (src["unread"]["source"]["label"].as_str(), &src["urgent"]),
            (Some("Kubernetes du cluster dev"), &json!(false))
        );
        assert!(plan["waiting_followed"].as_u64().is_some());
        assert_eq!(result(&out[0])["servers"][0]["default"], true);
        let sum = result(&out[1]);
        assert_eq!(sum["instance"], "Démo Argonis");
        assert_eq!(sum["server"], "Démo Argonis");
        let fs = result(&out[2]);
        assert_eq!(fs["count"], 2);
        assert_eq!(fs["next_offset"], 2);
        let t = result(&out[3]);
        assert_eq!(t["target"]["coolify"]["name"], "Blog");
        assert!(t["findings_total"].as_u64().unwrap() >= 1);
        assert_ne!(t["top_findings"].as_array().unwrap().len(), 0);
        assert!(t["top_findings"][0].get("cves").is_none(), "survol compact");
        assert_eq!(result(&out[4])["id"], "DEMO-2026-0001");
        assert_ne!(result(&out[5])["announcements"].as_array().unwrap().len(), 0);
        for f in result(&out[6])["findings"].as_array().unwrap() {
            assert_eq!(f["severity"], "CRITICAL");
        }
        assert_eq!(out[7]["result"]["isError"], true);
        let unknown = out[7]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(unknown.contains("faille DEMO-inconnue inconnue de ce serveur"), "{unknown}");
        assert!(out[8]["result"]["content"][0]["text"].as_str().unwrap().contains("serveur inconnu"));

        // Décider : remédiation, puis suivi enregistré et relu
        let f = &result(&out[2])["findings"][0];
        let (t, v) = (f["target_id"].clone(), f["vuln_id"].clone());
        let out = session_with_decision(&t, &v);
        assert!(result(&out[0])["remedies"].as_array().unwrap().iter().any(|r| r["recommended"] == true));
        assert_eq!(out[1]["result"]["isError"], true, "faux positif sans justification : {}", out[1]);
        assert_eq!(result(&out[2])["status"], "in_progress");
        let again = result(&out[3])["findings"].as_array().unwrap();
        assert!(again.iter().any(|x| x["target_id"] == t && x["vuln_id"] == v && x["status"] == "in_progress"));
    }

    fn session_with_decision(t: &Value, v: &Value) -> Vec<Value> {
        session(&[
            call(1, "argonis_remediation", json!({"target": t, "vuln": v})),
            call(2, "argonis_triage", json!({"target": t, "vuln": v, "status": "false_positive"})),
            call(
                3,
                "argonis_triage",
                json!({"target": t, "vuln": v, "status": "in_progress", "note": "mise à jour prévue"}),
            ),
            call(4, "argonis_findings", json!({"target": t, "limit": 200})),
        ])
    }

    #[test]
    fn the_plan_is_compact_and_a_gesture_is_detailed_by_its_id() {
        let out =
            session(&[call(1, "argonis_actions", json!({})), call(2, "argonis_actions", json!({"detail": true}))]);
        let (compact, full) = (result(&out[0]), result(&out[1]));
        let acts = compact["actions"].as_array().unwrap();
        assert_eq!(acts.len(), full["actions"].as_array().unwrap().len(), "aucun geste ne se perd");
        // Une ligne par geste : ni étapes, ni commande, ni liens ; les cibles comptées
        for (c, f) in acts.iter().zip(full["actions"].as_array().unwrap()) {
            assert_eq!(
                (&c["id"], &c["title"], &c["kind"], &c["fixes"]),
                (&f["id"], &f["title"], &f["kind"], &f["fixes"])
            );
            assert_eq!(c["targets"].as_u64(), f["targets"].as_array().map(|t| t.len() as u64));
            assert!(c.get("steps").is_none() && c.get("command").is_none() && c.get("links").is_none());
        }
        assert_eq!(compact["fixable"], full["fixable"], "les compteurs du plan restent");
        assert!(compact["detail_hint"].as_str().unwrap().contains("ids=["));
        assert!(compact.to_string().len() * 2 < full.to_string().len(), "nettement plus court");
        let unread = acts.iter().find(|a| a["kind"] == "unread").unwrap();
        assert_eq!(unread["unread"], "Kubernetes du cluster dev");

        let ids = [acts[1]["id"].clone(), json!("image|disparue"), acts[0]["id"].clone()];
        // Un filtre ne fait pas passer un geste nommé pour disparu
        let calm = acts.iter().find(|a| a["urgent"] != true).unwrap()["id"].clone();
        let named =
            session(&[call(1, "argonis_actions", json!({"ids": [calm], "urgent_only": true, "project": "aucun"}))]);
        let named = result(&named[0]);
        assert_eq!(named["actions"][0]["id"], calm);
        assert!(named.get("missing").is_none(), "{named}");
        let one = session(&[call(1, "argonis_actions", json!({"ids": ids}))]);
        let one = result(&one[0]);
        let got = one["actions"].as_array().unwrap();
        assert_eq!((got.len(), &got[0]["id"], &got[1]["id"]), (2, &ids[0], &ids[2]), "dans l'ordre demandé");
        assert!(got[0]["steps"].is_array(), "le détail");
        assert_eq!(one["missing"], json!(["image|disparue"]));
    }

    #[test]
    fn a_lot_without_keys_never_validates_the_whole_list() {
        // Un lot de pending_lots qui ne nomme aucun élément ne retombe pas sur la liste entière
        for keys in [json!([]), json!([" "]), json!(null)] {
            let lots = [json!({"id": "vide", "keys": keys})];
            assert!(lot_keys(&lots, "vide").is_err(), "lot sans clé : {keys}");
        }
        assert_eq!(lot_keys(&[json!({"id": "l", "keys": [" a "]})], "l").unwrap(), ["a"]);
    }

    #[test]
    fn a_reviewed_list_is_validated_but_for_a_few_lines() {
        let cron = "cron:/etc/cron.d/backup";
        let out = session(&[
            // La clé SSH de deploy se relit seule : « tout sauf la tâche » la ferait passer
            call(
                1,
                "argonis_intrusion_validate",
                json!({"node": "k3s-dev", "digest": "demo-digest", "except": [cron]}),
            ),
            call(
                2,
                "argonis_intrusion_validate",
                json!({"node": "k3s-dev", "digest": "demo-digest", "except": [cron], "lot": "origine"}),
            ),
            call(
                3,
                "argonis_intrusion_validate",
                json!({"node": "k3s-dev", "digest": "demo-digest", "except": [cron], "all": true}),
            ),
            call(4, "argonis_intrusion", json!({"node": "k3s-dev"})),
        ]);
        let refused = out[0]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(refused.contains("all=true") && refused.contains("Clé SSH de deploy"), "{refused}");
        assert_eq!(out[1]["result"]["isError"], true, "une sélection ne se mêle pas d'un lot");
        let ok = result(&out[2]);
        assert_eq!((ok["validated"].as_bool(), ok["pending"].as_u64()), (Some(false), Some(1)));
        assert_eq!(ok["left_aside"], json!([cron]));
        let n = &result(&out[3])["nodes"][0];
        assert_eq!(n["pending_entries"].as_array().unwrap().len(), 1, "la tâche attend, seule");

        // Un sélecteur mal formé ne valide jamais toute la liste : une chaîne seule est une clé,
        // une liste vide ou un autre type sont refusés
        let mal = |sel: Value| json!({"node": "k3s-dev", "digest": "demo-digest", "except": sel, "all": true});
        let out = session(&[
            call(1, "argonis_intrusion_validate", mal(json!(""))),
            call(2, "argonis_intrusion_validate", mal(json!([]))),
            call(3, "argonis_intrusion_validate", mal(json!([""]))),
            call(4, "argonis_intrusion_validate", mal(json!([1]))),
            call(5, "argonis_intrusion_validate", json!({"node": "k3s-dev", "digest": "demo-digest", "only": {}})),
            call(6, "argonis_intrusion_validate", json!({"node": "k3s-dev", "digest": "demo-digest", "keys": []})),
            call(
                7,
                "argonis_intrusion_validate",
                json!({"node": "k3s-dev", "digest": "demo-digest", "lot": ["origine"], "all": true}),
            ),
            call(8, "argonis_intrusion", json!({"node": "k3s-dev"})),
            call(9, "argonis_intrusion_validate", mal(json!(cron))),
            call(10, "argonis_intrusion", json!({"node": "k3s-dev"})),
        ]);
        for (i, o) in out[..7].iter().enumerate() {
            assert_eq!(o["result"]["isError"], true, "appel {} : {o}", i + 1);
        }
        assert_eq!(result(&out[7])["nodes"][0]["pending_entries"].as_array().unwrap().len(), 5, "rien n'est validé");
        assert_eq!(result(&out[8])["left_aside"], json!([cron]), "une chaîne seule est une clé");
        let left = &result(&out[9])["nodes"][0]["pending_entries"];
        assert_eq!(left.as_array().unwrap().len(), 1, "la tâche attend, seule : {left}");

        // only : exactement ces éléments, nommés un à un
        let out = session(&[call(
            1,
            "argonis_intrusion_validate",
            json!({"node": "k3s-dev", "digest": "demo-digest", "only": ["user:_apt", "unit:ssh.service"]}),
        )]);
        assert_eq!(result(&out[0])["pending"], 3);
    }

    #[test]
    fn a_whole_action_is_decided_with_its_id() {
        let plan = session(&[call(1, "argonis_actions", json!({}))]);
        let id = result(&plan[0])["actions"][0]["id"].clone();
        let out = session(&[
            call(1, "argonis_triage", json!({"action": id, "status": "accepted"})),
            call(2, "argonis_triage", json!({"action": id, "status": "accepted", "note": "réseau isolé"})),
            call(3, "argonis_triage", json!({"action": "image|inconnue", "status": "in_progress"})),
            call(4, "argonis_triage", json!({"status": "in_progress"})),
        ]);
        assert_eq!(out[0]["result"]["isError"], true, "risque accepté sans raison : {}", out[0]);
        let ok = result(&out[1]);
        assert_eq!(ok["decision"]["status"], "accepted");
        assert_eq!(ok["action_id"], id);
        assert_eq!(out[2]["result"]["isError"], true, "geste inconnu : {}", out[2]);
        assert_eq!(out[3]["result"]["isError"], true, "ni constat ni geste : {}", out[3]);
    }

    #[test]
    fn intrusions_are_read_decided_and_validated_on_a_reviewed_list() {
        let out = session(&[
            call(1, "argonis_intrusion", json!({})),
            call(2, "argonis_intrusion", json!({"node": "hote-incus", "min_severity": "critique"})),
            call(3, "argonis_intrusion_triage", json!({"id": 2, "status": "false_positive"})),
            call(4, "argonis_intrusion_triage", json!({"id": 2, "status": "accepted", "note": "clé de l'astreinte"})),
            call(5, "argonis_intrusion", json!({})),
            call(6, "argonis_intrusion", json!({"closed": true})),
            call(7, "argonis_intrusion_triage", json!({"id": 999, "status": "in_progress"})),
            call(8, "argonis_intrusion_validate", json!({"node": "k3s-dev"})),
            call(9, "argonis_intrusion_validate", json!({"node": "k3s-dev", "digest": "relu-hier", "all": true})),
            call(10, "argonis_intrusion_validate", json!({"node": "k3s-dev", "digest": "demo-digest", "all": true})),
            call(11, "argonis_intrusion", json!({"node": "k3s-dev"})),
        ]);
        let all = result(&out[0]);
        let nodes = all["nodes"].as_array().unwrap();
        let dev = nodes.iter().find(|n| n["node"] == "k3s-dev").unwrap();
        // Un contrôle indisponible ici se dit, sans empêcher la machine d'être vérifiée
        assert_eq!(dev["unverified"], false, "{dev}");
        assert!(dev["unavailable"]["journal-ssh"].is_string(), "{dev}");
        assert_eq!(dev["validated"], false);
        // La référence classée est relayée : à regarder d'abord, attendus avec leur raison
        let entries = dev["pending_entries"].as_array().unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!((dev["pending_review"].as_u64(), dev["pending_expected"].as_u64()), (Some(2), Some(3)));
        assert!(
            entries.iter().any(|e| e["expected"] == true && e["reason"].as_str().is_some_and(|r| r.contains("paquet")))
        );
        let host = nodes.iter().find(|n| n["node"] == "hote-incus").unwrap();
        assert_eq!(host["unverified"], false);
        assert_eq!(all["signals"][0]["severity"], "critique", "du plus grave au moins grave");
        assert_eq!(all["server"], "Démo Argonis");
        assert_eq!(result(&out[1])["signals"].as_array().unwrap().len(), 1);
        assert_eq!(out[2]["result"]["isError"], true, "faux positif sans justification");
        assert_eq!(result(&out[3])["status"], "accepted");
        assert_eq!(result(&out[4])["signals"].as_array().unwrap().len(), 1, "le signal accepté est clos");
        assert_eq!(result(&out[5])["signals"].as_array().unwrap().len(), 2);
        assert_eq!(out[6]["result"]["isError"], true, "signal inconnu");
        assert_eq!(out[7]["result"]["isError"], true, "sans condensé, rien n'est validé");
        let stale = out[8]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(out[8]["result"]["isError"] == true && stale.contains("a changé"), "{stale}");
        assert_eq!(result(&out[9])["validated"], true);
        let after = &result(&out[10])["nodes"][0];
        assert_eq!(after["validated"], true);
        assert_eq!(after["pending"], 0);
    }

    #[test]
    fn a_full_server_is_validated_lot_by_lot_never_whole_by_default() {
        let out = session(&[
            call(1, "argonis_intrusion", json!({"node": "k3s-dev"})),
            call(2, "argonis_intrusion_validate", json!({"node": "k3s-dev", "digest": "demo-digest"})),
            call(3, "argonis_intrusion_validate", json!({"node": "k3s-dev", "lot": "origine", "digest": "vu-hier"})),
            call(
                4,
                "argonis_intrusion_validate",
                json!({"node": "k3s-dev", "lot": "origine", "digest": "lot-origine"}),
            ),
            call(
                5,
                "argonis_intrusion_validate",
                json!({"node": "k3s-dev", "lot": "origine", "digest": "lot-origine"}),
            ),
            call(6, "argonis_intrusion", json!({"node": "k3s-dev"})),
        ]);
        let lots = result(&out[0])["nodes"][0]["pending_lots"].as_array().unwrap().clone();
        assert_eq!(lots.len(), 3, "les lots sont relayés");
        assert!(lots.iter().any(|l| l["single"] == true));
        // Un élément à relire seul reste : la machine entière n'est pas validée par défaut
        let whole = out[1]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(out[1]["result"]["isError"] == true && whole.contains("Clé SSH de deploy"), "{whole}");
        let stale = out[2]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(out[2]["result"]["isError"] == true && stale.contains("a changé"), "{stale}");
        assert_eq!(result(&out[3])["validated"], false, "le reste attend");
        let gone = out[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(out[4]["result"]["isError"] == true && gone.contains("déjà validé"), "{gone}");
        let after = &result(&out[5])["nodes"][0];
        assert_eq!((after["pending"].as_u64(), after["monitored"].as_bool()), (Some(2), Some(true)));
        assert_eq!(after["pending_lots"].as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn every_write_tool_asks_for_explicit_consent() {
        let writes: Vec<Tool> = tools().into_iter().filter(|t| !t.read_only).collect();
        assert_eq!(writes.len(), 5);
        for t in &writes {
            // Chaque outil d'écriture dit qu'il écrit, et qu'il attend un accord explicite
            assert!(t.description.contains("ÉCRIT") || t.description.contains("(écriture)"), "{}", t.name);
            assert!(t.description.contains("accord"), "{}", t.name);
            assert!(INSTRUCTIONS.contains(t.name), "le mode d'emploi nomme {}", t.name);
            assert_eq!(tool_json(t)["annotations"]["readOnlyHint"], false, "{}", t.name);
        }
        let pr = tool_json(writes.iter().find(|t| t.name == "argonis_open_pr").unwrap());
        assert_eq!(
            (pr["annotations"]["openWorldHint"].as_bool(), pr["annotations"]["idempotentHint"].as_bool()),
            (Some(true), Some(false))
        );
    }

    #[test]
    fn no_profile_explains_pairing() {
        let dir = std::env::temp_dir().join(format!("argonis-mcp-empty-{}", std::process::id()));
        let mut hub = Hub::new(ProfileStore::new(dir.join("profiles.json")));
        let e = hub.call("argonis_summary", &Map::new()).unwrap_err();
        assert!(e.contains("appairez"), "{e}");
    }
}
