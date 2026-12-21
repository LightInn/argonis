package store

import (
	"context"
	"database/sql"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Relevé par source (report.Source) : ce que chaque source a donné à la dernière analyse de
// chaque machine. Une table plutôt qu'une clé de meta : deux processus l'écrivent (le collecteur
// pour le principal et ses instances, le dashboard pour les secondaires qu'il reçoit), chacun ses
// lignes. Une source en échec compte les passages d'affilée où elle l'a été (failures).

const scanSourcesSchema = `
CREATE TABLE IF NOT EXISTS scan_sources (
	reporter TEXT NOT NULL,
	kind TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	node TEXT NOT NULL DEFAULT '',
	kubeconfig TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	items INTEGER NOT NULL DEFAULT 0,
	nodes INTEGER NOT NULL DEFAULT 0,
	unread INTEGER NOT NULL DEFAULT 0,
	failures INTEGER NOT NULL DEFAULT 0,
	failing_since TEXT NOT NULL DEFAULT '',
	off INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (reporter, kind, name)
);
`

// ScanSource : une source d'une machine, telle que relevée à sa dernière analyse.
type ScanSource struct {
	report.Source

	Reporter  string    // la machine qui la lit
	Secondary bool      // cette machine est un secondaire (service argonis-secondary)
	Failures  int       // analyses d'affilée où elle n'a pas pu être lue (0 : lue)
	Since     time.Time // première de ces analyses
}

// Failing : la source n'a pas pu être lue à la dernière analyse.
func (s ScanSource) Failing() bool { return s.Error != "" }

// ReplaceScanSources enregistre le relevé des sources kinds de la machine reporter : celles qui
// n'y sont plus sont oubliées. count : la fin d'une analyse (une source en échec compte alors un
// passage de plus) ; sinon un relevé au fil de l'eau, pendant l'analyse. Seules les lignes qui
// changent sont écrites : un tour où rien n'a changé ne touche pas aux données des constats.
func (s *Store) ReplaceScanSources(ctx context.Context, reporter string, kinds []string, ss []report.Source, count bool) error {
	// Lu hors transaction : chaque machine n'a qu'un écrivain (le collecteur pour le principal
	// et ses instances, le dashboard pour un secondaire), et ses relevés se suivent.
	old := map[[2]string]scanRow{}
	for _, kind := range kinds {
		if err := readSources(ctx, s.db, reporter, kind, old); err != nil {
			return err
		}
	}
	put := changedSources(old, kinds, ss, count) // old ne garde que les sources disparues
	if len(put) == 0 && len(old) == 0 {
		return nil
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, r := range put {
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO scan_sources(reporter, kind, name, node, kubeconfig, error, items, nodes, unread, failures, failing_since, off)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, reporter, r.src.Kind, r.src.Name, r.src.Node, r.src.Kubeconfig, r.src.Error, r.src.Items, r.src.Nodes, r.src.Unread, r.failures, r.since, r.src.Off); err != nil {
				return err
			}
		}
		for k := range old {
			if _, err := tx.ExecContext(ctx, `DELETE FROM scan_sources WHERE reporter = ? AND kind = ? AND name = ?`, reporter, k[0], k[1]); err != nil {
				return err
			}
		}
		return nil
	})
}

// changedSources : les lignes du relevé ss qui diffèrent de celles enregistrées (old), dont elles
// sont retirées ; ce qui reste dans old n'est plus relevé.
func changedSources(old map[[2]string]scanRow, kinds []string, ss []report.Source, count bool) []scanRow {
	var put []scanRow
	for _, n := range ss {
		if !slices.Contains(kinds, n.Kind) {
			continue
		}
		k := [2]string{n.Kind, n.Name}
		prev, had := old[k]
		delete(old, k)
		row := scanRow{src: n}
		row.src.Error = clipError(n.Error)
		row.failures, row.since = nextFailures(prev, row.src, count)
		if !had || prev != row {
			put = append(put, row)
		}
	}
	return put
}

// scanRow : une ligne de scan_sources, telle qu'enregistrée.
type scanRow struct {
	src      report.Source
	failures int
	since    string
}

func readSources(ctx context.Context, db *sql.DB, reporter, kind string, old map[[2]string]scanRow) error {
	rows, err := db.QueryContext(ctx, `SELECT name, node, kubeconfig, error, items, nodes, unread, failures, failing_since, off FROM scan_sources WHERE reporter = ? AND kind = ?`, reporter, kind)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		o := scanRow{src: report.Source{Kind: kind}}
		if err := rows.Scan(&o.src.Name, &o.src.Node, &o.src.Kubeconfig, &o.src.Error, &o.src.Items, &o.src.Nodes, &o.src.Unread, &o.failures, &o.since, &o.src.Off); err != nil {
			return err
		}
		old[[2]string{kind, o.src.Name}] = o
	}
	return rows.Err()
}

// nextFailures : les passages en échec d'affilée et le début de l'échec, après ce relevé.
func nextFailures(old scanRow, n report.Source, count bool) (int, string) {
	if n.Error == "" {
		return 0, ""
	}
	failures, since := 0, time.Now().UTC().Format(time.RFC3339)
	if old.src.Error != "" && old.since != "" {
		failures, since = old.failures, old.since
	}
	if count {
		failures++
	}
	return failures, since
}

func clipError(msg string) string {
	if r := []rune(msg); len(r) > 1000 {
		return string(r[:1000])
	}
	return msg
}

// ScanSources : le relevé des sources de toutes les machines, celles d'un secondaire révoqué
// exceptées ; les sources en échec d'abord. Rien pour un accès limité à un dossier.
func (s *Store) ScanSources(ctx context.Context, sc Scope) ([]ScanSource, error) {
	if sc.Limited { // les sources sont celles des machines
		return nil, nil
	}
	var out []ScanSource
	// Un nœud Kubernetes coupé (ARGONIS_K3S=false) dont un autre Argonis lit tout le cluster
	// (chart) n'est pas une source perdue : ses pods sont lus par l'autre.
	err := s.each(ctx, `SELECT k.reporter, k.kind, k.name, k.node, k.kubeconfig, k.error, k.items, k.nodes, k.unread, k.failures, k.failing_since, k.off, COALESCE(n.role, '') = 'secondary'
FROM scan_sources k LEFT JOIN nodes n ON n.name = k.reporter WHERE COALESCE(n.revoked, 0) = 0
AND NOT (k.off = 1 AND k.kind = 'kubernetes' AND k.node != '' AND EXISTS (SELECT 1 FROM kube_coverage c WHERE c.node = '' AND c.reporter != k.reporter
  AND instr(char(10) || c.nodes || char(10), char(10) || k.node || char(10)) > 0))`, func(r *sql.Rows) error {
		var x ScanSource
		var since string
		if err := r.Scan(&x.Reporter, &x.Kind, &x.Name, &x.Node, &x.Kubeconfig, &x.Error, &x.Items, &x.Nodes, &x.Unread, &x.Failures, &since, &x.Off, &x.Secondary); err != nil {
			return err
		}
		x.Since = ParseTime(since)
		out = append(out, x)
		return nil
	})
	slices.SortFunc(out, func(a, b ScanSource) int {
		return cmpOrInt(boolCmp(b.Failing(), a.Failing()), strings.Compare(a.Label(), b.Label()), strings.Compare(a.Reporter, b.Reporter))
	})
	return out, err
}

func cmpOrInt(vs ...int) int {
	for _, v := range vs {
		if v != 0 {
			return v
		}
	}
	return 0
}

// CoolifyRead : Coolify est relié (une source Coolify lue ou en échec, pas seulement présente).
func (s *Store) CoolifyRead(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_sources WHERE kind = ? AND off = 0`, report.SourceCoolify).Scan(&n)
	return n > 0, err
}

// FailingSources : les sources qui n'ont pas pu être lues à leur dernière analyse.
func FailingSources(ss []ScanSource) []ScanSource {
	return slices.DeleteFunc(slices.Clone(ss), func(s ScanSource) bool { return !s.Failing() })
}

// Label : la source en clair (« Kubernetes du cluster prod », « Docker de srv-a », « Coolify »).
func (s ScanSource) Label() string {
	switch s.Kind {
	case report.SourceKube:
		if s.Name != "" {
			return "Kubernetes du cluster " + s.Name
		}
		return "Kubernetes de " + s.Reporter
	case report.SourceDocker:
		return "Docker de " + s.Reporter
	case report.SourceIncus:
		return "Incus de " + s.Reporter
	case report.SourceProxmox:
		return "Proxmox de " + s.Reporter
	case report.SourceCoolify:
		return "Coolify"
	case report.SourceMachines:
		return "Machines de " + s.Reporter
	}
	return "Conteneurs de " + s.Reporter
}

// Count : ce que la source a donné, en clair (« 31 conteneurs », « 3 nœuds, 64 conteneurs »,
// « 4 instances, dont 1 sans ses paquets »).
func (s ScanSource) Count() string {
	n := strconv.Itoa(s.Items)
	switch s.Kind {
	case report.SourceIncus, report.SourceProxmox, report.SourceMachines:
		out := n + " " + pluralFr(s.Items, "instance", "instances")
		if s.Unread > 0 {
			out += ", dont " + strconv.Itoa(s.Unread) + " sans ses paquets (VM sans agent ?)"
		}
		return out
	case report.SourceCoolify:
		return n + " " + pluralFr(s.Items, "ressource", "ressources")
	case report.SourceKube:
		out := n + " " + pluralFr(s.Items, "conteneur", "conteneurs")
		if s.Nodes > 0 {
			out = strconv.Itoa(s.Nodes) + " " + pluralFr(s.Nodes, "nœud", "nœuds") + ", " + out
		} else if s.Node != "" {
			out += " (nœud " + s.Node + ")"
		}
		return out
	}
	return n + " " + pluralFr(s.Items, "conteneur", "conteneurs")
}

// Line : la source et ce qu'elle a donné, ou pourquoi elle n'a rien donné
// (« Kubernetes du cluster prod : 3 nœuds, 64 conteneurs »).
func (s ScanSource) Line() string {
	if s.Off {
		if v := offVars[s.Kind]; v != "" {
			line := s.Label() + " : présent, non lu (" + v + "=false)"
			if s.Items > 0 {
				line += ", " + s.Count()
			}
			return line
		}
		return s.Label() + " : présent, non relié"
	}
	if s.Failing() {
		return s.Label() + " : non lu (" + s.Cause() + ")"
	}
	return s.Label() + " : " + s.Count()
}

var httpCause = regexp.MustCompile(`(/[^\s:]*) ?: HTTP (\d{3})`)

// Cause : pourquoi la source n'a pas pu être lue, en quelques mots (« 403 sur /api/v1/pods »,
// « socket absent »), tirés du message relevé.
func (s ScanSource) Cause() string {
	msg := s.Error
	low := strings.ToLower(msg)
	switch m := httpCause.FindStringSubmatch(msg); {
	case m != nil && s.Kind == report.SourceCoolify && (m[2] == "401" || m[2] == "403"):
		return "jeton refusé (" + m[2] + " sur " + m[1] + ")"
	case m != nil:
		return m[2] + " sur " + m[1]
	case strings.Contains(low, "permission denied"):
		return "accès refusé au socket"
	case strings.Contains(low, "no such file or directory"):
		return "socket absent"
	case strings.Contains(low, "connection refused"):
		return "connexion refusée (service arrêté ?)"
	case strings.Contains(low, "401"), strings.Contains(low, "unauthorized"), strings.Contains(low, "unauthenticated"):
		return "jeton refusé"
	case strings.Contains(low, "deadline exceeded"), strings.Contains(low, "timeout"):
		return "pas de réponse dans le délai"
	}
	return shortCause(msg)
}

// shortCause : le message sur une ligne, 120 caractères au plus.
func shortCause(msg string) string {
	msg = strings.Join(strings.Fields(msg), " ")
	if r := []rune(msg); len(r) > 120 {
		return string(r[:120]) + "…"
	}
	return msg
}
