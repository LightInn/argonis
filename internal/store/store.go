// Package store conserve l'inventaire, les failles et l'historique des analyses dans SQLite.
//
// Modèle : une "cible" (l'hôte ou un conteneur) pointe vers une "source" de paquets
// (l'hôte, ou l'image du conteneur, identifiée par son ID et analysée une seule fois).
// Les failles sont rattachées aux paquets (écosystème, nom, version) ; les constats
// d'une cible se déduisent donc par jointure, sans duplication.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite" // pilote SQLite en Go pur

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// Store est la base Argonis.
type Store struct {
	db     *sql.DB
	cache  *readCache                 // nil : pas de cache (voir EnableReadCache)
	builds atomic.Int64               // instantanés calculés (mesures et tests)
	trace  atomic.Pointer[WriteTrace] // nil : écritures non relevées (voir TraceWrites)
	pace   pacer                      // laisse passer l'autre processus entre deux rafales d'écritures
	sheets string                     // « INDEXED BY vulns_sheet » quand l'index existe (vulnSheets)
	wait   *patience                  // nil : attente silencieuse du verrou (retryBusy) ; voir OpenPatient
}

// newStore : le Store d'une base ouverte et à jour.
func newStore(ctx context.Context, db *sql.DB) *Store {
	s := &Store{db: db}
	if ok, err := exists(ctx, db, `SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'vulns_sheet'`); err == nil && ok {
		s.sheets = " INDEXED BY vulns_sheet"
	}
	return s
}

const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT,
	status TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	phase TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	done INTEGER NOT NULL DEFAULT 0,
	total INTEGER NOT NULL DEFAULT 0,
	progress_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scan_requests (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	requested_at TEXT NOT NULL,
	kind TEXT NOT NULL DEFAULT 'full'
);
CREATE TABLE IF NOT EXISTS targets (
	id TEXT PRIMARY KEY,
	node TEXT NOT NULL DEFAULT '',
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	image TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL,
	state TEXT NOT NULL DEFAULT '',
	public_ports TEXT NOT NULL DEFAULT '',
	coolify_uuid TEXT NOT NULL DEFAULT '',
	coolify_name TEXT NOT NULL DEFAULT '',
	coolify_kind TEXT NOT NULL DEFAULT '',
	coolify_project TEXT NOT NULL DEFAULT '',
	coolify_fqdn TEXT NOT NULL DEFAULT '',
	coolify_git TEXT NOT NULL DEFAULT '',
	platform INTEGER NOT NULL DEFAULT 0,
	own INTEGER NOT NULL DEFAULT 0,
	exposed INTEGER NOT NULL DEFAULT 0,
	present INTEGER NOT NULL DEFAULT 1,
	last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sources (
	id TEXT PRIMARY KEY,
	scanned_at TEXT NOT NULL,
	error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS packages (
	source TEXT NOT NULL REFERENCES sources(id) ON DELETE CASCADE,
	ecosystem TEXT NOT NULL,
	name TEXT NOT NULL,
	version TEXT NOT NULL,
	purl TEXT NOT NULL DEFAULT '',
	location TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS packages_source ON packages(source);
CREATE INDEX IF NOT EXISTS packages_key ON packages(ecosystem, name, version);
CREATE TABLE IF NOT EXISTS package_checks (
	ecosystem TEXT NOT NULL,
	name TEXT NOT NULL,
	version TEXT NOT NULL,
	checked_at TEXT NOT NULL,
	PRIMARY KEY (ecosystem, name, version)
);
CREATE TABLE IF NOT EXISTS package_vulns (
	ecosystem TEXT NOT NULL,
	name TEXT NOT NULL,
	version TEXT NOT NULL,
	vuln_id TEXT NOT NULL,
	fixed TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	PRIMARY KEY (ecosystem, name, version, vuln_id)
);
CREATE INDEX IF NOT EXISTS package_vulns_vuln ON package_vulns(vuln_id);
CREATE TABLE IF NOT EXISTS nodes (
	name TEXT PRIMARY KEY,
	role TEXT NOT NULL,
	public_key TEXT NOT NULL DEFAULT '',
	registered_at TEXT NOT NULL,
	last_seen TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	interval_s INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS node_tasks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node TEXT NOT NULL,
	kind TEXT NOT NULL,
	requested_at TEXT NOT NULL,
	taken_at TEXT NOT NULL DEFAULT '',
	done_at TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS node_tasks_node ON node_tasks(node, id);
CREATE TABLE IF NOT EXISTS join_tokens (
	hash TEXT PRIMARY KEY,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS coolify_resources (
	uuid TEXT PRIMARY KEY,
	id INTEGER NOT NULL,
	name TEXT NOT NULL,
	kind TEXT NOT NULL,
	project TEXT NOT NULL DEFAULT '',
	fqdn TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT '',
	git_repository TEXT NOT NULL DEFAULT '',
	git_branch TEXT NOT NULL DEFAULT '',
	git_commit TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS vulns (
	id TEXT PRIMARY KEY,
	summary TEXT NOT NULL DEFAULT '',
	details TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL,
	score REAL NOT NULL DEFAULT 0,
	cves TEXT NOT NULL DEFAULT '',
	published TEXT NOT NULL DEFAULT '',
	modified TEXT NOT NULL DEFAULT '',
	refs TEXT NOT NULL DEFAULT '',
	raw TEXT NOT NULL DEFAULT ''
);
`

// Open ouvre (et crée au besoin) la base.
func Open(ctx context.Context, path string) (*Store, error) {
	return open(ctx, path, nil)
}

// open ouvre la base ; wait non nil : une commande qui dit ce qu'elle attend (OpenPatient).
func open(ctx context.Context, path string, wait *patience) (*Store, error) {
	// SQLite crée la base en 0644 et donne ses droits aux fichiers -wal et -shm.
	// On la crée nous-mêmes en 0660 (moins l'umask) pour que le dashboard, du groupe
	// argonis, puisse écrire ses demandes d'analyse.
	// Chmod explicite : une commande lancée à la main (umask 022) ne doit pas la créer en 0640.
	if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o660); err == nil { //nolint:gosec // G302 : le dashboard, du groupe argonis, doit pouvoir y écrire
		if err := errors.Join(f.Chmod(0o660), f.Close()); err != nil {
			return nil, fmt.Errorf("store: %w", err)
		}
	} else if !os.IsExist(err) && !os.IsPermission(err) {
		return nil, fmt.Errorf("store: %w", err)
	}
	// Deux processus écrivent (collecteur, web qui reçoit les secondaires) : l'envoi d'une grosse
	// machine peut tenir le verrou plus de dix secondes, et le collecteur perdait alors des fiches
	// (« database is locked »). Une minute d'attente vaut mieux qu'une écriture perdue.
	busyMS := 60000
	if wait != nil {
		busyMS = patientBusyMS
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(" + strconv.Itoa(busyMS) + ")&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite : un seul écrivain, on évite les verrous entre connexions
	prepare := func() error { return prepareDB(ctx, db) }
	if wait != nil {
		err = wait.retry(ctx, prepare)
	} else {
		err = prepare()
	}
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}
	s := newStore(ctx, db)
	s.wait = wait
	return s, nil
}

// prepareDB crée le schéma et fait les mises à niveau. Chaque étape regarde d'abord s'il y a
// quelque chose à faire, et une étape refusée faute de verrou n'a rien écrit : la relancer
// est sans risque.
func prepareDB(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, schema+devicesSchema+passkeysSchema+accessSchema+intelSchema+triageSchema+actionDecisionSchema+exposureDecisionSchema+intrusionSchema+intrusionQueueSchema+repoPRsSchema+metaSchema+bumpsSchema+latestVersionsSchema+nodeAlertsSchema+announceSchema+historySchema+historyTargetsSchema+historyLogSchema+servicesSchema+distroSchema+fleetSchema+cpeSchema+ubuntuSchema+listenSchema+autoUpdatesSchema+redeploySchema+recheckSchema+kubeCoverageSchema+scanSourcesSchema+genSchema()); err != nil {
		return fmt.Errorf("store: création du schéma: %w", err)
	}
	if err := seedGen(ctx, db); err != nil {
		return fmt.Errorf("store: création du schéma: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		return fmt.Errorf("store: migration: %w", err)
	}
	if err := genTriggers(ctx, db); err != nil {
		return fmt.Errorf("store: déclencheurs: %w", err)
	}
	return nil
}

// columnMigration ajoute une colonne absente ; ddl peut d'abord vider des tables.
type columnMigration struct {
	table, col string
	ddl        []string
}

func addColumn(table, col, decl string) columnMigration {
	return columnMigration{table, col, []string{`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + decl}}
}

// columnMigrations, dans l'ordre où les versions les ont ajoutées.
var columnMigrations = []columnMigration{
	// v0.1 : une seule machine. Les cibles sont désormais rattachées à une machine et
	// les sources nommées par machine : on repart d'un inventaire vide, recréé à la
	// prochaine analyse (les fiches de failles sont conservées).
	{"targets", "node", []string{
		`DELETE FROM targets`,
		`DELETE FROM sources`,
		`DELETE FROM packages`,
		`ALTER TABLE targets ADD COLUMN node TEXT NOT NULL DEFAULT ''`,
	}},
	addColumn("scan_requests", "kind", `TEXT NOT NULL DEFAULT 'full'`),
	{"scans", "phase", []string{
		`ALTER TABLE scans ADD COLUMN phase TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE scans ADD COLUMN detail TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE scans ADD COLUMN done INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE scans ADD COLUMN total INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE scans ADD COLUMN progress_at TEXT NOT NULL DEFAULT ''`,
	}},
	addColumn("targets", "exposed", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("targets", "own", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("target_settings", "origin", `TEXT NOT NULL DEFAULT ''`),
	// Pertinence : faits observés sur les paquets, attributs extraits des fiches de failles.
	// Topologie déclarée : rôle et coupure tolérée de chaque cible.
	addColumn("target_settings", "role", `TEXT NOT NULL DEFAULT ''`),
	addColumn("target_settings", "outage", `TEXT NOT NULL DEFAULT ''`),
	addColumn("packages", "dev", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("packages", "layer_cmd", `TEXT NOT NULL DEFAULT ''`),
	addColumn("packages", "reach", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("packages", "linked", `TEXT NOT NULL DEFAULT ''`),
	addColumn("vulns", "av", `TEXT NOT NULL DEFAULT ''`),
	addColumn("vulns", "imports", `TEXT NOT NULL DEFAULT ''`),
	addColumn("vulns", "feat_v", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("sources", "pkg_count", `INTEGER NOT NULL DEFAULT -1`),
	addColumn("targets", "project", `TEXT NOT NULL DEFAULT ''`),
	addColumn("coolify_resources", "link", `TEXT NOT NULL DEFAULT ''`),
	addColumn("coolify_resources", "build_pack", `TEXT NOT NULL DEFAULT ''`),
	addColumn("packages", "dep", `TEXT NOT NULL DEFAULT ''`),
	addColumn("packages", "via", `TEXT NOT NULL DEFAULT ''`),
	addColumn("sources", "inv_v", `INTEGER NOT NULL DEFAULT 0`),
	// Image : le dépôt et le commit d'où elle est construite (étiquettes OCI, SetImageOrigin).
	addColumn("sources", "origin", `TEXT NOT NULL DEFAULT ''`),
	addColumn("sources", "revision", `TEXT NOT NULL DEFAULT ''`),
	// Ce que l'image lance par défaut (report.ImageStart, en JSON) et ce qu'un conteneur lance à
	// la place (command, args) : la pertinence d'une faille de serveur de dev en dépend.
	addColumn("sources", "start", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "start_cmd", `TEXT NOT NULL DEFAULT ''`),
	// Par où une dépendance arrive, d'après le lockfile.
	addColumn("packages", "path", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "deploy", `TEXT NOT NULL DEFAULT ''`),
	addColumn("bumps", "link", `TEXT NOT NULL DEFAULT ''`),
	addColumn("bumps", "owner", `TEXT NOT NULL DEFAULT ''`),
	addColumn("bumps", "namespace", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "kernel_pkgs", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "reboot_required", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("nodes", "last_poll", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "image_digest", `TEXT NOT NULL DEFAULT ''`),
	addColumn("vulns", "minor", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_baselines", "expected", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("intrusion_baselines", "reason", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_runs", "unavailable", `TEXT NOT NULL DEFAULT '{}'`),
	// Revérification d'un geste : ses cibles et celles qui n'ont pas pu être relues.
	addColumn("rechecks", "targets", `TEXT NOT NULL DEFAULT ''`),
	addColumn("rechecks", "unread", `TEXT NOT NULL DEFAULT ''`),
	// … et ses failles exploitées à la demande, pour dire qu'elles sont parties.
	addColumn("rechecks", "kevs", `TEXT NOT NULL DEFAULT ''`),
	// Description du NIST, résumé des fiches qui n'en ont pas : les CVE déjà interrogées
	// sont redemandées au prochain passage pour la recevoir.
	{"nvd", "description", []string{
		`ALTER TABLE nvd ADD COLUMN description TEXT NOT NULL DEFAULT ''`,
		`UPDATE nvd SET checked_at = ''`,
	}},
	// Éditeur et produit des entrées KEV (alias.go) : le catalogue est relu au prochain passage.
	{"kev", "vendor", []string{
		`ALTER TABLE kev ADD COLUMN vendor TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE kev ADD COLUMN product TEXT NOT NULL DEFAULT ''`,
		`UPDATE feeds SET fetched_at = '' WHERE name = 'kev'`,
	}},
	addColumn("targets", "livepatch", `TEXT NOT NULL DEFAULT ''`),
	// Historique : ce qui explique une nouvelle, et les événements qui en comptent plusieurs.
	addColumn("history_events", "cause", `TEXT NOT NULL DEFAULT ''`),
	addColumn("history_events", "count", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("history_events", "count_relevant", `INTEGER NOT NULL DEFAULT 0`),
	// Dernier inventaire différent du précédent (scanned_at bouge aussi quand rien n'a changé).
	addColumn("sources", "changed_at", `TEXT NOT NULL DEFAULT ''`),
	addColumn("latest_versions", "series", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_baselines", "detail", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_baselines", "package", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_signals", "before", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_signals", "after", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_signals", "package", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_signals", "reason", `TEXT NOT NULL DEFAULT ''`),
	// Périmètre d'un contrôle (intrusion.Check.Scope) quand sa référence a été dressée : un
	// contrôle qui se met à suivre d'autres éléments ne les compte pas comme des écarts.
	addColumn("intrusion_checks", "scope", `INTEGER NOT NULL DEFAULT 0`),
	// Élément à relire disparu avant la validation : hors de la liste à relire et de la
	// validation, il reste dans la référence pour que son signal « Disparu » tienne.
	addColumn("intrusion_baselines", "gone", `INTEGER NOT NULL DEFAULT 0`),
	// Dossier et étiquettes choisis à la main (voir folders.go).
	addColumn("target_settings", "folder", `TEXT NOT NULL DEFAULT ''`),
	addColumn("target_settings", "labels", `TEXT NOT NULL DEFAULT ''`),
	// Serveur sans paquet : son binaire et d'où vient sa version (lue sans rien exécuter).
	addColumn("services", "exe", `TEXT NOT NULL DEFAULT ''`),
	addColumn("services", "version_from", `TEXT NOT NULL DEFAULT ''`),
	// v0.13 : passkeys de lecture seule (collègue qui voit l'état sans les réglages).
	addColumn("passkeys", "role", `TEXT NOT NULL DEFAULT 'admin'`),
	addColumn("passkey_codes", "role", `TEXT NOT NULL DEFAULT 'admin'`),
	// v0.19 : passkey de lecture limitée à un dossier (parc partagé entre clients ou équipes),
	// et appareil de l'API limité de même.
	addColumn("passkeys", "folder", `TEXT NOT NULL DEFAULT ''`),
	addColumn("passkey_codes", "folder", `TEXT NOT NULL DEFAULT ''`),
	addColumn("pair_codes", "folder", `TEXT NOT NULL DEFAULT ''`),
	addColumn("devices", "folder", `TEXT NOT NULL DEFAULT ''`),
	addColumn("vulns", "derived", `TEXT NOT NULL DEFAULT ''`), // classement du texte (derived.go)
	// Redémarrage nécessaire : paquets qui l'ont demandé, services sur une bibliothèque remplacée.
	addColumn("targets", "reboot_pkgs", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "restart_services", `TEXT NOT NULL DEFAULT ''`),
	addColumn("services", "config", `TEXT NOT NULL DEFAULT ''`),
	addColumn("services", "backup", `TEXT NOT NULL DEFAULT ''`),
	addColumn("coolify_resources", "backup", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "container_engine", `TEXT NOT NULL DEFAULT ''`),
	// Quand la version corrigée d'une faille est apparue pour ce paquet (vide : avant cette
	// colonne, ou pas de correctif) : un correctif de moins de 48 h sur un hôte qui se met à
	// jour seul n'est pas urgent (autoUpdateAction).
	addColumn("package_vulns", "fixed_seen", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "addresses", `TEXT NOT NULL DEFAULT ''`),
	addColumn("targets", "cloud", `TEXT NOT NULL DEFAULT ''`),
	// Tag d'image déplacé : l'image à jour est déjà sur la machine, le conteneur tourne sur l'ancienne.
	addColumn("targets", "tag_moved", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("targets", "built", `INTEGER NOT NULL DEFAULT 0`),
	// Fin du support étendu d'une branche (ELTS de Debian, ESM d'Ubuntu : voir os_eol.go).
	addColumn("eol_cycles", "extended", `TEXT NOT NULL DEFAULT ''`),
	// Version du kubelet de chaque nœud listé (« nom=version » par ligne) : le geste de k3s
	// nomme les nœuds qui n'envoient pas leur inventaire.
	addColumn("kube_coverage", "versions", `TEXT NOT NULL DEFAULT ''`),
	addColumn("scan_sources", "off", `INTEGER NOT NULL DEFAULT 0`),
	// v0.20 : qui a pris une décision de suivi (passkey, mot de passe, appareil), pour l'audit.
	addColumn("triage", "decided_by", `TEXT NOT NULL DEFAULT ''`),
	addColumn("triage_log", "decided_by", `TEXT NOT NULL DEFAULT ''`),
	addColumn("action_decisions", "decided_by", `TEXT NOT NULL DEFAULT ''`),
	addColumn("action_decision_log", "decided_by", `TEXT NOT NULL DEFAULT ''`),
	// Date de révocation d'un secondaire : un jeton d'ajout plus ancien ne le fait pas revenir
	// (vide : révoqué avant cette colonne, ou actif).
	addColumn("nodes", "revoked_at", `TEXT NOT NULL DEFAULT ''`),
	// Décision sur le geste d'une distribution (k3s, RKE2) : la version visée ce jour-là ; une
	// version plus récente publiée la fait tomber.
	addColumn("action_decisions", "target", `TEXT NOT NULL DEFAULT ''`),
	addColumn("host_listen", "admin", `TEXT NOT NULL DEFAULT ''`),
	// Issue 39 : les modules Go d'une source restés sans version (« (devel) »), un par ligne,
	// pour leur rendre leur version à l'ingestion sans parcourir les paquets à chaque tour
	// (main_version.go) ; rattrapés depuis les paquets à l'ajout de la colonne.
	{"sources", "go_devel", []string{
		`ALTER TABLE sources ADD COLUMN go_devel TEXT NOT NULL DEFAULT ''`,
		`UPDATE sources SET go_devel = COALESCE((SELECT group_concat(name, char(10)) FROM (SELECT DISTINCT name FROM packages
			WHERE packages.source = sources.id AND ecosystem = 'Go' AND version = '(devel)' ORDER BY name)), '')`,
	}},
	// … et l'étiquette OCI de version de l'image, telle que lue.
	addColumn("sources", "oci_version", `TEXT NOT NULL DEFAULT ''`),
	// v0.20.1 : le format d'inventaire d'un secondaire (report.InventoryVersion) et pourquoi il
	// n'a pas pu suivre la version du principal (report.FollowError).
	addColumn("nodes", "inventory_v", `INTEGER NOT NULL DEFAULT 0`),
	addColumn("nodes", "follow_error", `TEXT NOT NULL DEFAULT ''`),
	// Programme qui écoute sur un port (processus, unité, paquet, conteneur), hors de l'empreinte.
	addColumn("intrusion_baselines", "program", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_signals", "program", `TEXT NOT NULL DEFAULT ''`),
	// Issue 46 : une règle acceptée avec sa justification est close tant que l'élément ne change
	// pas. Celles acceptées avant cette colonne le deviennent ; leur empreinte se prend au
	// prochain passage.
	{"intrusion_signals", "accepted_at", []string{
		`ALTER TABLE intrusion_signals ADD COLUMN accepted_at TEXT NOT NULL DEFAULT ''`,
		`UPDATE intrusion_signals SET accepted_at=last_seen, closed_at=last_seen
			WHERE change='rule' AND closed_at='' AND status IN ('accepted','false_positive') AND status_note!=''`,
	}},
	addColumn("intrusion_signals", "accepted_fp", `TEXT NOT NULL DEFAULT ''`),
	addColumn("intrusion_signals", "decided_by", `TEXT NOT NULL DEFAULT ''`),
}

func (m columnMigration) apply(ctx context.Context, db *sql.DB) error {
	const has = `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`
	var n int
	if err := db.QueryRowContext(ctx, has, m.table, m.col).Scan(&n); err != nil || n > 0 {
		return err // lu sans verrou : une base à jour ne prend pas le verrou d'écriture
	}
	// Toutes ses instructions ou aucune : refusée faute de verrou, elle se relance entière
	// (OpenPatient), au lieu de trouver sa colonne et de sauter les instructions suivantes.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, has, m.table, m.col).Scan(&n); err != nil || n > 0 {
		return err // l'autre processus l'a faite entre-temps
	}
	for _, q := range m.ddl {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// migrate met à niveau une base créée par une version antérieure.
func migrate(ctx context.Context, db *sql.DB) error {
	for _, m := range columnMigrations {
		if err := m.apply(ctx, db); err != nil {
			return err
		}
	}
	// Nombre de paquets distincts par source, tenu à jour par ReplacePackages (le compter
	// à chaque affichage parcourait tout l'inventaire).
	// Chaque rattrapage regarde d'abord s'il a quelque chose à faire : une écriture, même vide,
	// prend le verrou de la base, et toute commande (argonis update, export…) attendait alors
	// la fin de l'écriture en cours du collecteur.
	if todo, err := exists(ctx, db, `SELECT 1 FROM sources WHERE pkg_count < 0 LIMIT 1`); err != nil || !todo {
		return errors.Join(err, migrateVulns(ctx, db))
	}
	if _, err := db.ExecContext(ctx, `UPDATE sources SET pkg_count = (SELECT COUNT(*) FROM (SELECT DISTINCT ecosystem, name, version
		FROM packages WHERE packages.source = sources.id)) WHERE pkg_count < 0`); err != nil {
		return err
	}
	return migrateVulns(ctx, db)
}

// migrateVulns : rattrapages des fiches, puis l'index ajouté après coup.
func migrateVulns(ctx context.Context, db *sql.DB) error {
	if err := backfillVulnFeatures(ctx, db); err != nil {
		return err
	}
	if todo, err := exists(ctx, db, `SELECT 1 FROM vulns WHERE cves <> '' AND id NOT IN (SELECT vuln_id FROM vuln_cves) LIMIT 1`); err != nil {
		return err
	} else if todo {
		if err := backfillVulnCVEs(ctx, db); err != nil {
			return err
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS targets_node ON targets(node)`); err != nil {
		return err
	}
	// Ce que l'instantané lit de chaque fiche : sans cet index, SQLite parcourait le JSON brut et
	// les détails (pages de débordement) pour atteindre les colonnes ajoutées après eux.
	_, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS vulns_sheet ON vulns(id, summary, severity, score, cves, published, av, imports, minor, derived)`)
	return err
}

// seedGen pose le compteur de modifications à sa création (jamais d'écriture ensuite).
func seedGen(ctx context.Context, db *sql.DB) error {
	if seeded, err := exists(ctx, db, `SELECT 1 FROM data_gen LIMIT 1`); err != nil || seeded {
		return err
	}
	_, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO data_gen(id, n) VALUES (1, 0)`)
	return err
}

// exists dit si la requête renvoie une ligne.
func exists(ctx context.Context, db *sql.DB, query string) (bool, error) {
	var one int
	switch err := db.QueryRowContext(ctx, query).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	return true, nil
}

// Close ferme la base.
func (s *Store) Close() error { return s.db.Close() }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// ParseTime lit une date stockée ; zéro si vide ou invalide.
func ParseTime(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

// tx exécute f dans une transaction d'écriture. Elle commence par BEGIN IMMEDIATE (_txlock
// de l'ouverture) : le verrou d'écriture est pris d'entrée, en attendant son tour (busy_timeout,
// puis quelques nouvelles tentatives : rien n'est perdu si l'autre processus écrit longtemps).
// Une transaction différée qui lit puis écrit échouait au contraire en SQLITE_BUSY, sans
// attendre, dès que l'autre processus avait écrit entre-temps. f doit rester courte : pas
// d'appel réseau ni de gros calcul dedans, l'autre processus attend.
func (s *Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	if err := s.pace.wait(ctx); err != nil {
		return err
	}
	defer s.pace.done()
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	if t := s.trace.Load(); t != nil {
		defer traced(t, time.Now())
	}
	if err := f(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// begin ouvre une transaction d'écriture (BEGIN IMMEDIATE : le verrou est pris d'entrée), en
// attendant son tour comme toute écriture (retryBusy : en silence pour un service, en le
// disant pour une commande). Sans pacer ni relevé : tx les ajoute.
func (s *Store) begin(ctx context.Context) (tx *sql.Tx, err error) {
	err = s.retryBusy(ctx, func() (err error) {
		tx, err = s.db.BeginTx(ctx, nil)
		return err
	})
	return tx, err
}

// ---- Demandes et historique d'analyse ----

// RequestScan enregistre une demande d'analyse : "full" (bouton du dashboard) ou
// "match" (nouvel inventaire reçu d'un secondaire, à croiser avec OSV).
func (s *Store) RequestScan(ctx context.Context, kind string) error {
	_, err := s.exec(ctx, `INSERT INTO scan_requests(requested_at, kind) VALUES (?, ?)`, now(), kind)
	return err
}

// TakeScanRequests consomme les demandes en attente et renvoie le type d'analyse
// à lancer : "full" si l'une l'exige, "match" sinon, "" s'il n'y en a pas. Les demandes
// d'une cible (revérification d'un geste) se prennent à part : TakeTargetScans.
func (s *Store) TakeScanRequests(ctx context.Context) (string, error) {
	var kind string
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var full, total int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(kind = 'full'), 0) FROM scan_requests WHERE kind NOT LIKE 'target:%'`).Scan(&total, &full); err != nil {
			return err
		}
		switch {
		case full > 0:
			kind = "full"
		case total > 0:
			kind = "match"
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM scan_requests WHERE kind NOT LIKE 'target:%'`)
		return err
	})
	return kind, err
}

// PendingScanRequest indique si une analyse complète demandée attend le collecteur.
func (s *Store) PendingScanRequest(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_requests WHERE kind = 'full'`).Scan(&n)
	return n > 0, err
}

// Scan est une exécution du collecteur.
type Scan struct {
	ID         int64
	Kind       string // full (inventaire + correspondance) ou match (correspondance seule)
	StartedAt  time.Time
	FinishedAt time.Time
	Status     string // running, ok, error
	Message    string
	Phase      string    // étape en cours (coolify, host, images, osv, vulns, intel)
	Detail     string    // précision sur l'étape (nom de l'image en cours…)
	Done       int       // avancement dans l'étape
	Total      int       // 0 : étape sans compteur
	ProgressAt time.Time // dernier signe de vie du collecteur
}

// SetScanProgress met à jour l'étape en cours d'une exécution.
func (s *Store) SetScanProgress(ctx context.Context, id int64, phase, detail string, done, total int) error {
	_, err := s.exec(ctx, `UPDATE scans SET phase=?, detail=?, done=?, total=?, progress_at=? WHERE id=?`, phase, detail, done, total, now(), id)
	return err
}

// StartScan ouvre une exécution.
func (s *Store) StartScan(ctx context.Context, kind string) (int64, error) {
	res, err := s.exec(ctx, `INSERT INTO scans(kind, started_at, status) VALUES (?, ?, 'running')`, kind, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishScan clôt une exécution.
func (s *Store) FinishScan(ctx context.Context, id int64, status, message string) error {
	_, err := s.exec(ctx, `UPDATE scans SET finished_at=?, status=?, message=? WHERE id=?`, now(), status, message, id)
	return err
}

// ScanInterrupted : le statut d'une analyse que l'arrêt demandé du collecteur a coupée et
// close, ni réussie (LastSuccess l'ignore) ni en échec. Son message dit si elle reprend.
const ScanInterrupted = "interrupted"

// Ce que le dashboard et `argonis status` disent d'une analyse interrompue, après « Dernière
// analyse … » : reprise au redémarrage (le service), ou non (argonis scan, coupé par Ctrl-C).
const (
	ScanResumesMessage = "interrompue par l'arrêt du collecteur, elle reprend au redémarrage"
	ScanStoppedMessage = "interrompue à la demande, sans reprise"
)

// scanKilledPrefix ouvre le message d'une analyse que rien n'a pu clore (arrêt brutal,
// mémoire épuisée, plantage), trouvée au démarrage. C'est un échec : si cela se répète, il
// faut le voir.
const scanKilledPrefix = "le collecteur s'est arrêté pendant l'analyse sans pouvoir la clore (arrêt brutal, mémoire épuisée ou plantage)"

// IsKilledScan dit si message est celui d'une analyse coupée net (MarkInterrupted).
func IsKilledScan(message string) bool { return strings.HasPrefix(message, scanKilledPrefix) }

// resumeKind : l'analyse à redemander pour reprendre une analyse coupée. Une revérification
// de geste reprend en rapprochement (ses gestes sont clos à part).
const resumeKind = `CASE kind WHEN 'full' THEN 'full' ELSE 'match' END`

// InterruptScan clôt l'analyse id, coupée par un arrêt demandé, et la redemande si resume.
func (s *Store) InterruptScan(ctx context.Context, id int64, resume bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		t, msg := now(), ScanStoppedMessage
		if resume {
			msg = ScanResumesMessage
			if _, err := tx.ExecContext(ctx, `INSERT INTO scan_requests(requested_at, kind) SELECT ?, `+resumeKind+` FROM scans WHERE id=? AND status='running'`, t, id); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE scans SET finished_at=?, status=?, message=? WHERE id=?`, t, ScanInterrupted, msg, id)
		return err
	})
}

// MarkInterrupted clôt en échec les exécutions restées "running", que rien n'a pu clore, et
// rend combien d'analyses ont été coupées net de suite (0 : aucune n'était en cours). Un
// échec, pas une interruption : une analyse tuée à chaque fois (mémoire) doit se voir. La
// première est redemandée ; à partir de la deuxième de suite, plus de reprise immédiate, pour
// ne pas boucler en silence (le collecteur attend alors un intervalle, voir Loop).
func (s *Store) MarkInterrupted(ctx context.Context) (killed int, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var running int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans WHERE status='running'`).Scan(&running); err != nil || running == 0 {
			return err
		}
		prev, err := killedInARow(ctx, tx)
		if err != nil {
			return err
		}
		killed = prev + 1
		t, msg := now(), scanKilledPrefix+" ; elle est relancée, voir journalctl -u argonis-collector"
		if killed == 1 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO scan_requests(requested_at, kind) SELECT ?, `+resumeKind+` FROM scans WHERE status='running'`, t); err != nil {
				return err
			}
		} else {
			msg = fmt.Sprintf("%s, %d fois de suite ; plus de reprise immédiate : la prochaine analyse attend l'intervalle prévu (ou « Analyser maintenant »), voir journalctl -u argonis-collector", scanKilledPrefix, killed)
		}
		_, err = tx.ExecContext(ctx, `UPDATE scans SET finished_at=?, status='error', message=? WHERE status='running'`, t, msg)
		return err
	})
	return killed, err
}

// killedInARow : combien des dernières analyses closes l'ont été coupées net, de suite.
func killedInARow(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT message FROM scans WHERE status<>'running' ORDER BY id DESC LIMIT 50`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return 0, err
		}
		if !IsKilledScan(msg) {
			break
		}
		n++
	}
	return n, rows.Err()
}

// Scans renvoie les dernières exécutions, la plus récente d'abord ; rien pour un accès limité
// à un dossier.
func (s *Store) Scans(ctx context.Context, sc Scope, limit int) ([]Scan, error) {
	if sc.Limited { // le journal des analyses nomme toutes les machines
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, started_at, COALESCE(finished_at,''), status, message, phase, detail, done, total, progress_at FROM scans ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		var sc Scan
		var st, fin, pa string
		if err := rows.Scan(&sc.ID, &sc.Kind, &st, &fin, &sc.Status, &sc.Message, &sc.Phase, &sc.Detail, &sc.Done, &sc.Total, &pa); err != nil {
			return nil, err
		}
		sc.StartedAt, sc.FinishedAt, sc.ProgressAt = ParseTime(st), ParseTime(fin), ParseTime(pa)
		out = append(out, sc)
	}
	return out, rows.Err()
}

// LastSuccess renvoie la fin de la dernière exécution réussie du type donné.
func (s *Store) LastSuccess(ctx context.Context, kind string) (time.Time, error) {
	var v sql.NullString
	// Une revérification de geste (target) rapproche tout, comme un tour « match ».
	err := s.db.QueryRowContext(ctx, `SELECT MAX(finished_at) FROM scans WHERE status='ok' AND (kind=? OR kind='full' OR (?='match' AND kind='target'))`, kind, kind).Scan(&v)
	return ParseTime(v.String), err
}

// ---- Cibles et inventaire ----

// Target est l'hôte ou un conteneur.
type Target struct {
	ID             string
	Node           string // machine qui porte la cible
	Kind           string // host, container
	Name           string
	Image          string
	ImageDigest    string // condensat de l'image dans son registre ("" : inconnu)
	TagMoved       bool   // le tag désigne une autre image, déjà sur la machine (conteneur à recréer)
	Source         string
	State          string
	PublicPorts    []string
	CoolifyUUID    string
	CoolifyName    string
	CoolifyKind    string
	CoolifyProject string
	CoolifyFQDN    string
	CoolifyGit     string
	Platform       bool // conteneur de Coolify lui-même
	Own            bool // logiciel développé par vous (motif ARGONIS_OWN_IMAGES ou annotation Kubernetes)
	Built          bool // image construite sur la machine (Own l'est alors aussi) : la raison montrée
	// Project regroupe les cibles d'une même application : projet Coolify, docker compose,
	// application Kubernetes ou espace de noms. Vide pour l'hôte et l'inconnu.
	Project string
	Deploy  *report.Deploy // comment la cible est déployée (nil : inconnu)
	// Command et Args : ce que lance le conteneur à la place de la commande de son image
	// (report.Container) ; nil : celle de l'image.
	Command, Args []string
	// KernelPkgs (hôte) : « source version » des paquets du noyau qui tourne. Vide : inconnu,
	// rien n'est conclu sur les autres versions installées.
	KernelPkgs     []string
	RebootRequired bool // un redémarrage attend : un noyau plus récent est installé sans tourner
	// RebootPkgs (hôte) : les paquets qui ont demandé le redémarrage, quand la distribution le dit.
	RebootPkgs []string
	// RestartServices (hôte) : unités systemd qui tournent encore avec une bibliothèque remplacée.
	RestartServices []string
	// ContainerEngine (hôte) : le moteur de conteneurs de la machine (services.Engine*, "" : aucun vu).
	ContainerEngine string
	// Addresses (hôte) : les adresses de la machine (nil : inconnues), voir report.Report.Addresses.
	Addresses []string
	// Livepatch (hôte) : les correctifs à chaud du noyau en place (noms de /sys/kernel/livepatch,
	// séparés par des virgules ; vide : aucun).
	Livepatch string
	// Cloud (hôte) : le cloud à NAT 1:1 qui l'héberge (services.Cloud*, "" : aucun reconnu).
	Cloud string
	// Exposure : l'exposition déclarée ou constatée (Exposure*, "" : devinée par l'adresse
	// d'écoute), calculée par l'instantané (exposition.go), jamais enregistrée.
	Exposure string
	Present  bool
	LastSeen time.Time
}

// SyncTargets enregistre les cibles d'une machine vues lors de l'analyse et marque
// absentes les autres cibles de cette machine. Si onlyKind est donné, seules les
// cibles de ce type peuvent être marquées absentes (liste des conteneurs indisponible).
//
// Seul ce qui change est écrit : une cible apparue, modifiée ou disparue. Une cible présente
// et inchangée ne l'est pas, sa date de dernière présence non plus : last_seen ne sert qu'aux
// cibles absentes, et prend alors la date où l'absence est constatée.
func (s *Store) SyncTargets(ctx context.Context, node string, targets []Target, onlyKind string) error {
	return s.syncTargets(ctx, node, targets, func(_ string, k syncedTarget) bool { return onlyKind == "" || k.kind == onlyKind })
}

// SyncSomeTargets enregistre les cibles relues d'une machine (revérification d'un geste) :
// seules celles de ids peuvent être marquées absentes, les autres cibles de la machine
// restent telles quelles.
func (s *Store) SyncSomeTargets(ctx context.Context, node string, targets []Target, ids []string) error {
	return s.syncTargets(ctx, node, targets, func(id string, _ syncedTarget) bool { return slices.Contains(ids, id) })
}

// syncTargets : SyncTargets, où mayGo dit quelles cibles connues et non vues sont absentes.
func (s *Store) syncTargets(ctx context.Context, node string, targets []Target, mayGo func(string, syncedTarget) bool) error {
	known, err := s.syncedTargets(ctx, node)
	if err != nil {
		return err
	}
	upserts, gone := targetChanges(node, known, targets, mayGo)
	ts := now()
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
	if len(upserts)+len(gone) == 0 && !anyAbsentSince(known, cutoff) {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range upserts {
			_, err := tx.ExecContext(ctx, `
INSERT INTO targets(id, node, kind, name, image, source, state, public_ports, coolify_uuid, coolify_name, coolify_kind,
	coolify_project, coolify_fqdn, coolify_git, platform, own, exposed, present, last_seen, project, deploy, kernel_pkgs, reboot_required, image_digest,
	reboot_pkgs, restart_services, container_engine, addresses, cloud, tag_moved, built, start_cmd, livepatch)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET node=excluded.node, kind=excluded.kind, name=excluded.name, image=excluded.image, source=excluded.source,
	state=excluded.state, public_ports=excluded.public_ports, coolify_uuid=excluded.coolify_uuid,
	coolify_name=excluded.coolify_name, coolify_kind=excluded.coolify_kind, coolify_project=excluded.coolify_project,
	coolify_fqdn=excluded.coolify_fqdn, coolify_git=excluded.coolify_git, platform=excluded.platform, own=excluded.own,
	exposed=excluded.exposed, present=1, last_seen=excluded.last_seen, project=excluded.project, deploy=excluded.deploy,
	kernel_pkgs=excluded.kernel_pkgs, reboot_required=excluded.reboot_required, image_digest=excluded.image_digest,
	reboot_pkgs=excluded.reboot_pkgs, restart_services=excluded.restart_services,
	container_engine=excluded.container_engine, addresses=excluded.addresses, cloud=excluded.cloud, tag_moved=excluded.tag_moved, built=excluded.built,
	start_cmd=excluded.start_cmd, livepatch=excluded.livepatch`,
				t.ID, node, t.Kind, t.Name, t.Image, t.Source, t.State, strings.Join(t.PublicPorts, ","), t.CoolifyUUID,
				t.CoolifyName, t.CoolifyKind, t.CoolifyProject, t.CoolifyFQDN, t.CoolifyGit, t.Platform, t.Own,
				Exposed(t.PublicPorts, t.CoolifyFQDN), ts, t.Project, deployJSON(t.Deploy), strings.Join(t.KernelPkgs, "\n"), t.RebootRequired, t.ImageDigest,
				strings.Join(t.RebootPkgs, "\n"), strings.Join(t.RestartServices, "\n"), t.ContainerEngine,
				strings.Join(t.Addresses, ","), t.Cloud, t.TagMoved, t.Built, startCmdJSON(t.Command, t.Args), t.Livepatch)
			if err != nil {
				return err
			}
		}
		for _, id := range gone {
			if _, err := tx.ExecContext(ctx, `UPDATE targets SET present=0, last_seen=? WHERE id=?`, ts, id); err != nil {
				return err
			}
		}
		// Les cibles disparues depuis plus de 7 jours sont oubliées.
		_, err := tx.ExecContext(ctx, `DELETE FROM targets WHERE node=? AND present=0 AND last_seen < ?`, node, cutoff)
		return err
	})
}

// targetChanges : les cibles à écrire (apparues, modifiées, revenues) et celles disparues.
func targetChanges(node string, known map[string]syncedTarget, targets []Target, mayGo func(string, syncedTarget) bool) (upserts []Target, gone []string) {
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		seen[t.ID] = true
		if k, ok := known[t.ID]; !ok || !k.present || k.sig != targetSig(node, t) {
			upserts = append(upserts, t)
		}
	}
	for id, k := range known {
		if k.present && !seen[id] && mayGo(id, k) {
			gone = append(gone, id)
		}
	}
	slices.Sort(gone)
	return upserts, gone
}

// anyAbsentSince dit si une cible est absente depuis avant cutoff (à oublier).
func anyAbsentSince(known map[string]syncedTarget, cutoff string) bool {
	for _, k := range known {
		if !k.present && k.lastSeen < cutoff {
			return true
		}
	}
	return false
}

// syncedTarget : ce que SyncTargets sait d'une cible enregistrée.
type syncedTarget struct {
	kind, sig, lastSeen string
	present             bool
}

// syncedTargets lit les cibles enregistrées d'une machine.
func (s *Store) syncedTargets(ctx context.Context, node string) (map[string]syncedTarget, error) {
	out := map[string]syncedTarget{}
	err := s.each(ctx, `SELECT id, kind, name, image, source, state, public_ports, coolify_uuid, coolify_name, coolify_kind,
	coolify_project, coolify_fqdn, coolify_git, platform, own, exposed, present, last_seen, project, deploy, kernel_pkgs, reboot_required, image_digest,
	reboot_pkgs, restart_services, container_engine, addresses, cloud, tag_moved, built, start_cmd, livepatch
	FROM targets WHERE node=?`, func(rows *sql.Rows) error {
		var id string
		var t Target
		var ports, kernel, deploy, rebootPkgs, restart, addrs, start string
		var exposed bool
		var r syncedTarget
		if err := rows.Scan(&id, &t.Kind, &t.Name, &t.Image, &t.Source, &t.State, &ports, &t.CoolifyUUID, &t.CoolifyName, &t.CoolifyKind,
			&t.CoolifyProject, &t.CoolifyFQDN, &t.CoolifyGit, &t.Platform, &t.Own, &exposed, &r.present, &r.lastSeen, &t.Project, &deploy,
			&kernel, &t.RebootRequired, &t.ImageDigest, &rebootPkgs, &restart, &t.ContainerEngine, &addrs, &t.Cloud, &t.TagMoved, &t.Built, &start, &t.Livepatch); err != nil {
			return err
		}
		t.Command, t.Args = parseStartCmd(start)
		t.RebootPkgs, t.RestartServices = splitNonEmpty(rebootPkgs, "\n"), splitNonEmpty(restart, "\n")
		t.Addresses = splitNonEmpty(addrs, ",")
		r.kind = t.Kind
		r.sig = rowSig(node, t, ports, kernel, deploy, exposed)
		out[id] = r
		return nil
	}, node)
	return out, err
}

// targetSig : l'empreinte des colonnes d'une cible telle qu'elle serait écrite.
func targetSig(node string, t Target) string {
	return rowSig(node, t, strings.Join(t.PublicPorts, ","), strings.Join(t.KernelPkgs, "\n"), deployJSON(t.Deploy), Exposed(t.PublicPorts, t.CoolifyFQDN))
}

func rowSig(node string, t Target, ports, kernel, deploy string, exposed bool) string {
	return strings.Join([]string{
		node, t.Kind, t.Name, t.Image, t.Source, t.State, ports, t.CoolifyUUID, t.CoolifyName, t.CoolifyKind,
		t.CoolifyProject, t.CoolifyFQDN, t.CoolifyGit, strconv.FormatBool(t.Platform), strconv.FormatBool(t.Own), strconv.FormatBool(exposed),
		t.Project, deploy, kernel, strconv.FormatBool(t.RebootRequired), t.ImageDigest,
		strings.Join(t.RebootPkgs, "\n"), strings.Join(t.RestartServices, "\n"), t.ContainerEngine,
		strings.Join(t.Addresses, ","), t.Cloud, strconv.FormatBool(t.TagMoved), strconv.FormatBool(t.Built), t.Livepatch,
		startCmdJSON(t.Command, t.Args),
	}, "\x1f")
}

// HasSource indique si une source a déjà été inventoriée avec succès, au format actuel.
func (s *Store) HasSource(ctx context.Context, id string) (bool, error) {
	return s.HasSourceAt(ctx, id, InventoryVersion)
}

// HasSourceAt indique si une source a déjà été inventoriée avec succès, au format inv au moins.
// Un secondaire plus ancien que le principal (inv plus bas) n'a pas à refaire une image déjà
// lue : il la lirait dans son propre format, pas dans celui du principal.
func (s *Store) HasSourceAt(ctx context.Context, id string, inv int) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources WHERE id=? AND error='' AND inv_v >= ?`, id, min(inv, InventoryVersion)).Scan(&n)
	return n > 0, err
}

// Pkg est un paquet d'une source.
type Pkg struct {
	Ecosystem, Name, Version, PURL, Location string

	// Faits observés par le collecteur (voir internal/relevance).
	DevOnly  bool     // dépendance du groupe « dev » d'un lockfile
	LayerCmd string   // commande de la couche d'image qui a installé le paquet
	Reach    bool     // les packages Go liés dans le binaire ont été analysés
	Linked   []string // import paths de ce module liés dans le binaire
	Dep      string   // rôle dans le projet : direct, indirect, system ("" : inconnu)
	Via      []string // dépendance indirecte : dépendances directes qui la tirent
	Path     string   // par où elle arrive, d'après le lockfile (« strapi > @vitejs/plugin-react > vite »)
}

// InventoryVersion est la version du format d'inventaire. Une source enregistrée avec une
// version plus ancienne est inventoriée de nouveau (2 : rôle direct / indirect des paquets ;
// 3 : dépôt et commit d'où l'image est construite, ses étiquettes OCI ; 4 : version du paquet
// source de Debian et Ubuntu, version du module principal d'un binaire Go lue sur l'image ;
// 5 : chemin des dépendances npm et devDependencies d'après le lockfile, commande de démarrage
// de l'image).
const InventoryVersion = 5

// ReplacePackages remplace l'inventaire d'une source. scanErr non vide note un échec
// (l'inventaire précédent est alors conservé). Un inventaire identique au précédent (celui
// de l'hôte, refait à chaque tour) n'est pas réécrit : seule sa date l'est.
func (s *Store) ReplacePackages(ctx context.Context, source string, pkgs []Pkg, scanErr string) error {
	return s.ReplacePackagesAt(ctx, source, pkgs, scanErr, InventoryVersion)
}

// ReplacePackagesAt : ReplacePackages pour un inventaire lu au format inv (celui de la machine
// qui l'a lu, report.InventoryVersion). Celui d'un secondaire plus ancien que le principal
// garde ce format : une fois à jour, le secondaire relira l'image dans le nouveau.
func (s *Store) ReplacePackagesAt(ctx context.Context, source string, pkgs []Pkg, scanErr string, inv int) error {
	inv = min(inv, InventoryVersion)
	if scanErr != "" {
		_, err := s.exec(ctx, `INSERT INTO sources(id, scanned_at, error) VALUES (?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET scanned_at=excluded.scanned_at, error=excluded.error`, source, now(), scanErr)
		return err
	}
	same, err := s.samePackages(ctx, source, pkgs, inv)
	if err != nil {
		return err
	}
	if same {
		_, err := s.exec(ctx, `UPDATE sources SET scanned_at=? WHERE id=?`, now(), source)
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error { return writePackages(ctx, tx, source, pkgs, inv) })
}

// writePackages remplace les paquets d'une source. packages n'a pas de déclencheur de
// data_gen (des dizaines de milliers de lignes) : le compteur avance ici, une fois. On n'arrive
// ici que si l'inventaire a changé (ReplacePackages) ; une version mise à jour sans que le
// nombre de paquets bouge ne laisse aucune trace dans sources.
func writePackages(ctx context.Context, tx *sql.Tx, source string, pkgs []Pkg, inv int) error {
	if _, err := tx.ExecContext(ctx, `UPDATE data_gen SET n = n + 1 WHERE id = 1`); err != nil {
		return err
	}
	distinct := map[PkgKey]bool{}
	for _, p := range pkgs {
		distinct[PkgKey{p.Ecosystem, p.Name, p.Version}] = true
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sources(id, scanned_at, changed_at, error, pkg_count, inv_v, go_devel) VALUES (?1, ?2, ?2, '', ?3, ?4, ?5)
		ON CONFLICT(id) DO UPDATE SET scanned_at=excluded.scanned_at, changed_at=excluded.changed_at, error='', pkg_count=excluded.pkg_count, inv_v=excluded.inv_v,
		go_devel=excluded.go_devel`,
		source, now(), len(distinct), inv, goDevel(pkgs)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE source=?`, source); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO packages(source, ecosystem, name, version, purl, location, dev, layer_cmd, reach, linked, dep, via, path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, p := range pkgs {
		if _, err := stmt.ExecContext(ctx, source, p.Ecosystem, p.Name, p.Version, p.PURL, p.Location,
			p.DevOnly, p.LayerCmd, p.Reach, strings.Join(p.Linked, "\n"), p.Dep, strings.Join(p.Via, "\n"), p.Path); err != nil {
			return err
		}
	}
	return nil
}

// samePackages dit si la source est déjà inventoriée, sans erreur, au format actuel, avec
// exactement ces paquets.
func (s *Store) samePackages(ctx context.Context, source string, pkgs []Pkg, inv int) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources WHERE id=? AND error='' AND inv_v >= ?`, source, inv).Scan(&n)
	if err != nil || n == 0 {
		return false, err
	}
	want := make([]string, len(pkgs))
	for i, p := range pkgs {
		want[i] = pkgSig(p)
	}
	have := make([]string, 0, len(pkgs))
	err = s.each(ctx, `SELECT ecosystem, name, version, purl, location, dev, layer_cmd, reach, linked, dep, via, path FROM packages WHERE source=?`, func(rows *sql.Rows) error {
		var p Pkg
		var linked, via string
		if err := rows.Scan(&p.Ecosystem, &p.Name, &p.Version, &p.PURL, &p.Location, &p.DevOnly, &p.LayerCmd, &p.Reach, &linked, &p.Dep, &via, &p.Path); err != nil {
			return err
		}
		p.Linked, p.Via = splitNonEmpty(linked, "\n"), splitNonEmpty(via, "\n")
		have = append(have, pkgSig(p))
		return nil
	}, source)
	if err != nil || len(have) != len(want) {
		return false, err
	}
	slices.Sort(want)
	slices.Sort(have)
	return slices.Equal(want, have), nil
}

// pkgSig : l'empreinte d'un paquet tel qu'il est écrit.
func pkgSig(p Pkg) string {
	return strings.Join([]string{
		p.Ecosystem, p.Name, p.Version, p.PURL, p.Location, strconv.FormatBool(p.DevOnly), p.LayerCmd,
		strconv.FormatBool(p.Reach), strings.Join(p.Linked, "\n"), p.Dep, strings.Join(p.Via, "\n"), p.Path,
	}, "\x1f")
}

// PruneSources supprime les sources qu'aucune cible n'utilise plus (images supprimées),
// ainsi que les failles de paquets qui n'existent plus nulle part. Ce qui est à supprimer est
// cherché d'abord, en lecture : la plupart du temps il n'y a rien, et rien n'est écrit (les
// DELETE à sous-requête parcouraient des tables entières en tenant le verrou d'écriture).
// Chaque suppression revérifie sa condition : une cible apparue entre-temps garde sa source.
func (s *Store) PruneSources(ctx context.Context) error {
	var sources, vulnIDs []string
	var keys []prunedKey
	scanKey := func(rows *sql.Rows) error {
		var k prunedKey
		err := rows.Scan(&k.table, &k.Ecosystem, &k.Name, &k.Version)
		keys = append(keys, k)
		return err
	}
	err := errors.Join(
		s.each(ctx, `SELECT id FROM sources WHERE id NOT IN (SELECT source FROM targets)
			UNION SELECT DISTINCT source FROM packages WHERE source NOT IN (SELECT id FROM sources)`, func(rows *sql.Rows) error {
			var id string
			err := rows.Scan(&id)
			sources = append(sources, id)
			return err
		}),
		s.each(ctx, orphanKeysQuery, scanKey),
	)
	if err != nil {
		return err
	}
	if err := s.batched(ctx, len(sources), func(tx *sql.Tx, i int) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sources WHERE id=? AND id NOT IN (SELECT source FROM targets)`, sources[i]); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE source=? AND source NOT IN (SELECT id FROM sources)`, sources[i])
		return err
	}); err != nil {
		return err
	}
	if len(sources) > 0 { // les paquets supprimés ont pu rendre d'autres failles orphelines
		keys = keys[:0]
		if err := s.each(ctx, orphanKeysQuery, scanKey); err != nil {
			return err
		}
	}
	if err := s.batched(ctx, len(keys), func(tx *sql.Tx, i int) error {
		k := keys[i]
		//nolint:gosec // G202 : k.table vient de la requête ci-dessus, une liste de tables en dur
		_, err := tx.ExecContext(ctx, `DELETE FROM `+k.table+` WHERE ecosystem=? AND name=? AND version=? AND NOT EXISTS (SELECT 1 FROM packages p
			WHERE p.ecosystem=? AND p.name=? AND p.version=?)`, k.Ecosystem, k.Name, k.Version, k.Ecosystem, k.Name, k.Version)
		return err
	}); err != nil {
		return err
	}
	if err := s.each(ctx, `SELECT id FROM vulns WHERE id NOT IN (SELECT vuln_id FROM package_vulns) AND id NOT IN (SELECT cve FROM cpe_ranges)`, func(rows *sql.Rows) error {
		var id string
		err := rows.Scan(&id)
		vulnIDs = append(vulnIDs, id)
		return err
	}); err != nil {
		return err
	}
	return s.batched(ctx, len(vulnIDs), func(tx *sql.Tx, i int) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE id=? AND id NOT IN (SELECT vuln_id FROM package_vulns) AND id NOT IN (SELECT cve FROM cpe_ranges)`, vulnIDs[i]); err != nil {
			return err
		}
		// Les numéros CVE de la fiche partent avec elle (sinon une adresse en CVE y renverrait).
		_, err := tx.ExecContext(ctx, `DELETE FROM vuln_cves WHERE vuln_id=? AND NOT EXISTS (SELECT 1 FROM vulns WHERE id=?)`, vulnIDs[i], vulnIDs[i])
		return err
	})
}

// orphanKeysQuery : les paquets disparus dont package_vulns ou package_checks gardent des lignes.
const orphanKeysQuery = `SELECT 'package_vulns', ecosystem, name, version FROM package_vulns t WHERE NOT EXISTS (SELECT 1 FROM packages p
	WHERE p.ecosystem=t.ecosystem AND p.name=t.name AND p.version=t.version) GROUP BY ecosystem, name, version
UNION ALL SELECT 'package_checks', ecosystem, name, version FROM package_checks t WHERE NOT EXISTS (SELECT 1 FROM packages p
	WHERE p.ecosystem=t.ecosystem AND p.name=t.name AND p.version=t.version)`

// prunedKey : un paquet disparu dont une table garde encore des lignes.
type prunedKey struct {
	PkgKey

	table string
}

// PkgKey identifie un paquet pour OSV.
type PkgKey struct {
	Ecosystem, Name, Version string
}

// UniquePackages renvoie les paquets distincts de toutes les sources.
func (s *Store) UniquePackages(ctx context.Context) ([]PkgKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ecosystem, name, version FROM packages ORDER BY 1, 2, 3`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PkgKey
	for rows.Next() {
		var k PkgKey
		if err := rows.Scan(&k.Ecosystem, &k.Name, &k.Version); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// InventoryKey résume ce dont dépend un rapprochement : les paquets distincts de la base et les
// cibles présentes avec leur source. Deux clés égales : un rapprochement n'apprendrait rien de
// plus (les constats d'une cible nouvelle sur des paquets connus suivent déjà, par jointure).
func (s *Store) InventoryKey(ctx context.Context) (string, error) {
	h := sha256.New()
	for _, q := range []string{
		`SELECT DISTINCT ecosystem, name, version FROM packages ORDER BY 1, 2, 3`,
		`SELECT id, source, '' FROM targets WHERE present = 1 ORDER BY 1`,
	} {
		if err := s.each(ctx, q, func(r *sql.Rows) error {
			var a, b, c string
			if err := r.Scan(&a, &b, &c); err != nil {
				return err
			}
			_, err := fmt.Fprintf(h, "%s\x00%s\x00%s\n", a, b, c)
			return err
		}); err != nil {
			return "", err
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---- Failles ----

// PkgVuln relie un paquet à une faille.
type PkgVuln struct {
	VulnID string
	Fixed  string
}

// SetPackageVulns remplace les failles connues d'un paquet, en gardant la date de première détection.
func (s *Store) SetPackageVulns(ctx context.Context, k PkgKey, vulns []PkgVuln) error {
	return s.LinkVulns(ctx, []PackageVulns{{Key: k, Vulns: vulns}})
}

// PackageVulns : les failles d'un paquet.
type PackageVulns struct {
	Key   PkgKey
	Vulns []PkgVuln
}

// linkChange : ce qui change dans les failles d'un paquet.
type linkChange struct {
	key    PkgKey
	upsert []PkgVuln // nouvelles, ou version corrigée changée
	drop   []string  // plus concernées
}

// LinkVulns enregistre les failles de chaque paquet, en gardant la date de première
// détection. Seuls les changements sont écrits : d'un tour à l'autre presque rien ne bouge,
// et réécrire les dizaines de milliers de liens tenait le verrou d'écriture plusieurs
// secondes, à chaque tour, et faisait recalculer tous les constats au dashboard.
func (s *Store) LinkVulns(ctx context.Context, sets []PackageVulns) error {
	known, err := s.knownLinks(ctx, sets)
	if err != nil {
		return err
	}
	changes := linkChanges(sets, known)
	ts := now()
	return s.batched(ctx, len(changes), func(tx *sql.Tx, i int) error {
		c := changes[i]
		for _, v := range c.upsert {
			// fixed_seen : quand un correctif apparaît ; gardé s'il en change seulement de version.
			if _, err := tx.ExecContext(ctx, `INSERT INTO package_vulns(ecosystem, name, version, vuln_id, fixed, first_seen, fixed_seen)
				VALUES (?, ?, ?, ?, ?, ?, CASE WHEN ?5 = '' THEN '' ELSE ?6 END)
				ON CONFLICT DO UPDATE SET fixed = excluded.fixed, fixed_seen = CASE
					WHEN excluded.fixed = '' THEN ''
					WHEN package_vulns.fixed <> '' THEN package_vulns.fixed_seen
					ELSE excluded.fixed_seen END`,
				c.key.Ecosystem, c.key.Name, c.key.Version, v.VulnID, v.Fixed, ts); err != nil {
				return err
			}
		}
		for _, id := range c.drop {
			if _, err := tx.ExecContext(ctx, `DELETE FROM package_vulns WHERE ecosystem=? AND name=? AND version=? AND vuln_id=?`,
				c.key.Ecosystem, c.key.Name, c.key.Version, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// linkChanges : ce qui change dans les failles de chaque paquet.
func linkChanges(sets []PackageVulns, known map[PkgKey]map[string]string) []linkChange {
	var changes []linkChange
	for _, set := range sets {
		old := known[set.Key]
		c := linkChange{key: set.Key}
		keep := make(map[string]bool, len(set.Vulns))
		for _, v := range set.Vulns {
			keep[v.VulnID] = true
			if fixed, ok := old[v.VulnID]; !ok || fixed != v.Fixed {
				c.upsert = append(c.upsert, v)
			}
		}
		for id := range old {
			if !keep[id] {
				c.drop = append(c.drop, id)
			}
		}
		if len(c.upsert)+len(c.drop) > 0 {
			changes = append(changes, c)
		}
	}
	return changes
}

// knownLinks lit les failles déjà rattachées aux paquets donnés (faille → version corrigée) :
// tous les liens d'une traite pour un rapprochement complet (ou sets nil), paquet par paquet sinon.
func (s *Store) knownLinks(ctx context.Context, sets []PackageVulns) (map[PkgKey]map[string]string, error) {
	out := make(map[PkgKey]map[string]string, len(sets))
	scan := func(rows *sql.Rows) error {
		var k PkgKey
		var id, fixed string
		if err := rows.Scan(&k.Ecosystem, &k.Name, &k.Version, &id, &fixed); err != nil {
			return err
		}
		m := out[k]
		if m == nil {
			m = map[string]string{}
			out[k] = m
		}
		m[id] = fixed
		return nil
	}
	const q = `SELECT ecosystem, name, version, vuln_id, fixed FROM package_vulns`
	if sets == nil || len(sets) > 64 {
		return out, s.each(ctx, q, scan)
	}
	for _, set := range sets {
		if err := s.each(ctx, q+` WHERE ecosystem=? AND name=? AND version=?`, scan, set.Key.Ecosystem, set.Key.Name, set.Key.Version); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Vuln est une fiche de faille simplifiée.
type Vuln struct {
	ID         string
	Summary    string
	Details    string
	Severity   string
	Score      float64
	CVEs       []string
	Published  time.Time
	Modified   time.Time
	References []string
	Raw        string
}

// KnownLinks lit toutes les failles rattachées aux paquets (paquet → faille → version corrigée).
func (s *Store) KnownLinks(ctx context.Context) (map[PkgKey]map[string]string, error) {
	return s.knownLinks(ctx, nil)
}

// EachVulnRaw lit la fiche OSV brute des failles ids, par lots, et appelle fn pour chacune
// trouvée (dans un ordre quelconque). Une seule requête par lot, au lieu de GetVuln par fiche.
func (s *Store) EachVulnRaw(ctx context.Context, ids []string, fn func(id, raw string) error) error {
	const chunk = 500
	for i := 0; i < len(ids); i += chunk {
		part := ids[i:min(i+chunk, len(ids))]
		args := make([]any, len(part))
		for j, id := range part {
			args[j] = id
		}
		q := `SELECT id, raw FROM vulns WHERE id IN (?` + strings.Repeat(`, ?`, len(part)-1) + `)`
		if err := s.each(ctx, q, func(r *sql.Rows) error {
			var id, raw string
			if err := r.Scan(&id, &raw); err != nil {
				return err
			}
			return fn(id, raw)
		}, args...); err != nil {
			return err
		}
	}
	return nil
}

// VulnModified renvoie la date de modification connue d'une faille.
func (s *Store) VulnModified(ctx context.Context, id string) (time.Time, bool, error) {
	var m string
	err := s.db.QueryRowContext(ctx, `SELECT modified FROM vulns WHERE id=?`, id).Scan(&m)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	return ParseTime(m), err == nil, err
}

// VulnsModified renvoie la date de modification de toutes les fiches connues.
func (s *Store) VulnsModified(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, modified FROM vulns`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id, m string
		if err := rows.Scan(&id, &m); err != nil {
			return nil, err
		}
		out[id] = ParseTime(m)
	}
	return out, rows.Err()
}

// UpsertVuln enregistre ou met à jour une fiche.
func (s *Store) UpsertVuln(ctx context.Context, v Vuln) error {
	return s.UpsertVulns(ctx, []Vuln{v})
}

// UpsertVulns enregistre ou met à jour des fiches, par lots. Les attributs de pertinence
// sont extraits avant d'écrire : la transaction ne fait qu'écrire.
func (s *Store) UpsertVulns(ctx context.Context, vs []Vuln) error {
	type feats struct{ av, imports, minor, summary, text string }
	fs := make([]feats, len(vs))
	for i, v := range vs {
		fs[i].av, fs[i].imports, fs[i].minor = encodeFeatures(relevance.ParseFeatures(v.Raw))
		fs[i].summary = osv.ShortSummary(v.Summary, v.Details)
		fs[i].text = classifyText(v.ID, fs[i].summary, v.Details).encode()
	}
	return s.batched(ctx, len(vs), func(tx *sql.Tx, i int) error {
		v, f := vs[i], fs[i]
		_, err := tx.ExecContext(ctx, `
INSERT INTO vulns(id, summary, details, severity, score, cves, published, modified, refs, raw, av, imports, minor, feat_v, derived)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET summary=excluded.summary, details=excluded.details, severity=excluded.severity,
	score=excluded.score, cves=excluded.cves, published=excluded.published, modified=excluded.modified,
	refs=excluded.refs, raw=excluded.raw, av=excluded.av, imports=excluded.imports, minor=excluded.minor, feat_v=excluded.feat_v,
	derived=excluded.derived`,
			v.ID, f.summary, v.Details, v.Severity, v.Score, strings.Join(v.CVEs, ","), fmtTime(v.Published),
			fmtTime(v.Modified), strings.Join(v.References, "\n"), v.Raw, f.av, f.imports, f.minor, relevance.FeaturesVersion, f.text)
		if err != nil {
			return err
		}
		return setVulnCVEs(ctx, tx, v.ID, v.CVEs)
	})
}

// GetVuln lit une fiche. Pour un accès limité à un dossier (sc.Limited), seulement celle
// d'une faille que le dossier a ou a eue (constat, historique, suivi) : une autre répond
// sql.ErrNoRows, comme une faille inconnue, sans dire qu'elle existe ailleurs.
func (s *Store) GetVuln(ctx context.Context, sc Scope, id string) (Vuln, error) {
	var v Vuln
	if ok, err := s.vulnInScope(ctx, sc, id); err != nil {
		return v, err
	} else if !ok {
		return v, sql.ErrNoRows
	}
	var cves, pub, mod, refs string
	err := s.db.QueryRowContext(ctx, `SELECT id, summary, details, severity, score, cves, published, modified, refs, raw FROM vulns WHERE id=?`, id).
		Scan(&v.ID, &v.Summary, &v.Details, &v.Severity, &v.Score, &cves, &pub, &mod, &refs, &v.Raw)
	if err != nil {
		return v, err
	}
	v.CVEs = splitNonEmpty(cves, ",")
	v.References = splitNonEmpty(refs, "\n")
	v.Published, v.Modified = ParseTime(pub), ParseTime(mod)
	v.Summary = osv.ShortSummary(v.Summary, v.Details)
	if v.Summary == "" && len(v.CVEs) > 0 {
		// Ni résumé ni détails : la description du NIST, si elle a été téléchargée.
		var desc string
		if s.db.QueryRowContext(ctx, `SELECT n.description FROM vuln_cves vc JOIN nvd n ON n.cve = vc.cve WHERE vc.vuln_id = ? AND n.description <> '' LIMIT 1`, id).Scan(&desc) == nil {
			v.Summary = osv.ShortSummary("", desc)
		}
	}
	return v, nil
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func splitNonEmpty(s, sep string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, sep)
}

// OpenReadOnly ouvre une base existante sans pouvoir y écrire (PRAGMA query_only) :
// pour le serveur MCP, qui ne fait que lire. Le schéma doit déjà être à jour, ce que
// fait le collecteur à son démarrage.
func OpenReadOnly(ctx context.Context, path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=query_only(1)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return nil, errors.Join(fmt.Errorf("store: %w", err), db.Close())
	}
	return newStore(ctx, db), nil
}

func deployJSON(d *report.Deploy) string {
	if d == nil {
		return ""
	}
	b, _ := json.Marshal(d)
	return string(b)
}

func parseDeploy(s string) *report.Deploy {
	if s == "" {
		return nil
	}
	var d report.Deploy
	if json.Unmarshal([]byte(s), &d) != nil {
		return nil
	}
	return &d
}

// Types de cible.
const (
	KindHost      = "host"      // la machine elle-même
	KindContainer = "container" // un conteneur ou un pod
)

// Littéraux du paquet, nommés une fois.
const (
	floatingTag = "latest" // tag flottant, qui ne désigne aucune version
	prOpen      = "open"   // PR ouverte
	prMerged    = "merged" // PR fusionnée
	goStdlib    = "stdlib" // bibliothèque standard de Go
)

// Écosystèmes (noms d'OSV).
const (
	ecoNpm       = "npm"
	ecoPyPI      = "PyPI"
	ecoGo        = "Go"
	ecoMaven     = "Maven"
	ecoCrates    = "crates.io"
	ecoRubyGems  = "RubyGems"
	ecoPackagist = "Packagist"
	ecoNuGet     = "NuGet"
)
