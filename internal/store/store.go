// Package store conserve l'inventaire, les failles et l'historique des analyses dans SQLite.
//
// Modèle : une "cible" (l'hôte ou un conteneur) pointe vers une "source" de paquets
// (l'hôte, ou l'image du conteneur, identifiée par son ID et analysée une seule fois).
// Les failles sont rattachées aux paquets (écosystème, nom, version) ; les constats
// d'une cible se déduisent donc par jointure, sans duplication.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pilote SQLite en Go pur
)

// Store est la base Argonis.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT,
	status TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS scan_requests (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	requested_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
	id TEXT PRIMARY KEY,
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
func Open(path string) (*Store, error) {
	// SQLite crée la base en 0644 et donne ses droits aux fichiers -wal et -shm.
	// On la crée nous-mêmes en 0660 (moins l'umask) pour que le dashboard, du groupe
	// argonis, puisse écrire ses demandes d'analyse.
	if f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o660); err == nil {
		f.Close()
	} else if !os.IsPermission(err) {
		return nil, fmt.Errorf("store: %w", err)
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite : un seul écrivain, on évite les verrous entre connexions
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: création du schéma: %w", err)
	}
	return &Store{db: db}, nil
}

// Close ferme la base.
func (s *Store) Close() error { return s.db.Close() }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// ParseTime lit une date stockée ; zéro si vide ou invalide.
func ParseTime(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

func (s *Store) tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// ---- Demandes et historique d'analyse ----

// RequestScan enregistre une demande d'analyse (bouton du dashboard).
func (s *Store) RequestScan(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO scan_requests(requested_at) VALUES (?)`, now())
	return err
}

// TakeScanRequests consomme les demandes en attente et indique s'il y en avait.
func (s *Store) TakeScanRequests(ctx context.Context) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scan_requests`)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// PendingScanRequest indique si une demande attend le collecteur.
func (s *Store) PendingScanRequest(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_requests`).Scan(&n)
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
}

// StartScan ouvre une exécution.
func (s *Store) StartScan(ctx context.Context, kind string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO scans(kind, started_at, status) VALUES (?, ?, 'running')`, kind, now())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishScan clôt une exécution.
func (s *Store) FinishScan(ctx context.Context, id int64, status, message string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET finished_at=?, status=?, message=? WHERE id=?`, now(), status, message, id)
	return err
}

// MarkInterrupted clôt les exécutions restées "running" (arrêt brutal du collecteur).
func (s *Store) MarkInterrupted(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scans SET finished_at=?, status='error', message='interrompue' WHERE status='running'`, now())
	return err
}

// Scans renvoie les dernières exécutions, la plus récente d'abord.
func (s *Store) Scans(ctx context.Context, limit int) ([]Scan, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, kind, started_at, COALESCE(finished_at,''), status, message FROM scans ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		var sc Scan
		var st, fin string
		if err := rows.Scan(&sc.ID, &sc.Kind, &st, &fin, &sc.Status, &sc.Message); err != nil {
			return nil, err
		}
		sc.StartedAt, sc.FinishedAt = ParseTime(st), ParseTime(fin)
		out = append(out, sc)
	}
	return out, rows.Err()
}

// LastSuccess renvoie la fin de la dernière exécution réussie du type donné.
func (s *Store) LastSuccess(ctx context.Context, kind string) (time.Time, error) {
	var v sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT MAX(finished_at) FROM scans WHERE status='ok' AND (kind=? OR kind='full')`, kind).Scan(&v)
	return ParseTime(v.String), err
}

// ---- Cibles et inventaire ----

// Target est l'hôte ou un conteneur.
type Target struct {
	ID             string
	Kind           string // host, container
	Name           string
	Image          string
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
	Present        bool
	LastSeen       time.Time
}

// SyncTargets enregistre les cibles vues lors de l'analyse et marque les autres absentes.
func (s *Store) SyncTargets(ctx context.Context, targets []Target) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE targets SET present=0`); err != nil {
			return err
		}
		ts := now()
		for _, t := range targets {
			_, err := tx.ExecContext(ctx, `
INSERT INTO targets(id, kind, name, image, source, state, public_ports, coolify_uuid, coolify_name, coolify_kind,
	coolify_project, coolify_fqdn, coolify_git, platform, present, last_seen)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, name=excluded.name, image=excluded.image, source=excluded.source,
	state=excluded.state, public_ports=excluded.public_ports, coolify_uuid=excluded.coolify_uuid,
	coolify_name=excluded.coolify_name, coolify_kind=excluded.coolify_kind, coolify_project=excluded.coolify_project,
	coolify_fqdn=excluded.coolify_fqdn, coolify_git=excluded.coolify_git, platform=excluded.platform,
	present=1, last_seen=excluded.last_seen`,
				t.ID, t.Kind, t.Name, t.Image, t.Source, t.State, strings.Join(t.PublicPorts, ","), t.CoolifyUUID,
				t.CoolifyName, t.CoolifyKind, t.CoolifyProject, t.CoolifyFQDN, t.CoolifyGit, t.Platform, ts)
			if err != nil {
				return err
			}
		}
		// Les cibles disparues depuis plus de 7 jours sont oubliées.
		cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339)
		_, err := tx.ExecContext(ctx, `DELETE FROM targets WHERE present=0 AND last_seen < ?`, cutoff)
		return err
	})
}

// HasSource indique si une source a déjà été inventoriée avec succès.
func (s *Store) HasSource(ctx context.Context, id string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sources WHERE id=? AND error=''`, id).Scan(&n)
	return n > 0, err
}

// Pkg est un paquet d'une source.
type Pkg struct {
	Ecosystem, Name, Version, PURL, Location string
}

// ReplacePackages remplace l'inventaire d'une source. scanErr non vide note un échec
// (l'inventaire précédent est alors conservé).
func (s *Store) ReplacePackages(ctx context.Context, source string, pkgs []Pkg, scanErr string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if scanErr != "" {
			_, err := tx.ExecContext(ctx, `INSERT INTO sources(id, scanned_at, error) VALUES (?, ?, ?)
				ON CONFLICT(id) DO UPDATE SET scanned_at=excluded.scanned_at, error=excluded.error`, source, now(), scanErr)
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sources(id, scanned_at, error) VALUES (?, ?, '')
			ON CONFLICT(id) DO UPDATE SET scanned_at=excluded.scanned_at, error=''`, source, now()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE source=?`, source); err != nil {
			return err
		}
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO packages(source, ecosystem, name, version, purl, location) VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, p := range pkgs {
			if _, err := stmt.ExecContext(ctx, source, p.Ecosystem, p.Name, p.Version, p.PURL, p.Location); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneSources supprime les sources qu'aucune cible n'utilise plus (images supprimées),
// ainsi que les failles de paquets qui n'existent plus nulle part.
func (s *Store) PruneSources(ctx context.Context) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sources WHERE id NOT IN (SELECT source FROM targets)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM packages WHERE source NOT IN (SELECT id FROM sources)`); err != nil {
			return err
		}
		for _, t := range []string{"package_vulns", "package_checks"} {
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+t+` WHERE NOT EXISTS (SELECT 1 FROM packages p
				WHERE p.ecosystem=`+t+`.ecosystem AND p.name=`+t+`.name AND p.version=`+t+`.version)`); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE id NOT IN (SELECT vuln_id FROM package_vulns)`)
		return err
	})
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

// ---- Failles ----

// PkgVuln relie un paquet à une faille.
type PkgVuln struct {
	VulnID string
	Fixed  string
}

// SetPackageVulns remplace les failles connues d'un paquet, en gardant la date de première détection.
func (s *Store) SetPackageVulns(ctx context.Context, k PkgKey, vulns []PkgVuln) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		ts := now()
		ids := make([]any, 0, len(vulns)+3)
		ids = append(ids, k.Ecosystem, k.Name, k.Version)
		for _, v := range vulns {
			_, err := tx.ExecContext(ctx, `INSERT INTO package_vulns(ecosystem, name, version, vuln_id, fixed, first_seen)
				VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET fixed=excluded.fixed`,
				k.Ecosystem, k.Name, k.Version, v.VulnID, v.Fixed, ts)
			if err != nil {
				return err
			}
			ids = append(ids, v.VulnID)
		}
		q := `DELETE FROM package_vulns WHERE ecosystem=? AND name=? AND version=?`
		if len(vulns) > 0 {
			q += ` AND vuln_id NOT IN (?` + strings.Repeat(",?", len(vulns)-1) + `)`
		}
		if _, err := tx.ExecContext(ctx, q, ids...); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO package_checks(ecosystem, name, version, checked_at) VALUES (?, ?, ?, ?)
			ON CONFLICT DO UPDATE SET checked_at=excluded.checked_at`, k.Ecosystem, k.Name, k.Version, ts)
		return err
	})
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

// VulnModified renvoie la date de modification connue d'une faille.
func (s *Store) VulnModified(ctx context.Context, id string) (time.Time, bool, error) {
	var m string
	err := s.db.QueryRowContext(ctx, `SELECT modified FROM vulns WHERE id=?`, id).Scan(&m)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	return ParseTime(m), err == nil, err
}

// UpsertVuln enregistre ou met à jour une fiche.
func (s *Store) UpsertVuln(ctx context.Context, v Vuln) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO vulns(id, summary, details, severity, score, cves, published, modified, refs, raw)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET summary=excluded.summary, details=excluded.details, severity=excluded.severity,
	score=excluded.score, cves=excluded.cves, published=excluded.published, modified=excluded.modified,
	refs=excluded.refs, raw=excluded.raw`,
		v.ID, v.Summary, v.Details, v.Severity, v.Score, strings.Join(v.CVEs, ","), fmtTime(v.Published),
		fmtTime(v.Modified), strings.Join(v.References, "\n"), v.Raw)
	return err
}

// GetVuln lit une fiche.
func (s *Store) GetVuln(ctx context.Context, id string) (Vuln, error) {
	var v Vuln
	var cves, pub, mod, refs string
	err := s.db.QueryRowContext(ctx, `SELECT id, summary, details, severity, score, cves, published, modified, refs, raw FROM vulns WHERE id=?`, id).
		Scan(&v.ID, &v.Summary, &v.Details, &v.Severity, &v.Score, &cves, &pub, &mod, &refs, &v.Raw)
	if err != nil {
		return v, err
	}
	v.CVEs = splitNonEmpty(cves, ",")
	v.References = splitNonEmpty(refs, "\n")
	v.Published, v.Modified = ParseTime(pub), ParseTime(mod)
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
