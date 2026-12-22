package store

import (
	"cmp"
	"context"
	"database/sql"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
)

// Historique des constats.
//
// Les constats sont recalculés à chaque lecture : une faille corrigée disparaît sans
// laisser de trace. Après chaque analyse, le collecteur compare donc les constats présents
// à ceux de l'analyse précédente (history_open) et inscrit dans history_events ce qui est
// apparu et ce qui a disparu, avec la raison. history_daily garde les compteurs du jour,
// pour suivre l'évolution sans recalculer le passé. Le web ne fait que lire ces tables.
const historySchema = `
CREATE TABLE IF NOT EXISTS history_open (
	target_id TEXT NOT NULL,
	vuln_id TEXT NOT NULL,
	ecosystem TEXT NOT NULL,
	package TEXT NOT NULL,
	version TEXT NOT NULL,
	target_name TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	priority INTEGER NOT NULL DEFAULT 0,
	relevance TEXT NOT NULL DEFAULT '',
	kev INTEGER NOT NULL DEFAULT 0,
	opened_at TEXT NOT NULL,
	PRIMARY KEY (target_id, vuln_id, ecosystem, package)
);
CREATE TABLE IF NOT EXISTS history_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	at TEXT NOT NULL,
	kind TEXT NOT NULL,
	target_id TEXT NOT NULL,
	target_name TEXT NOT NULL DEFAULT '',
	project TEXT NOT NULL DEFAULT '',
	vuln_id TEXT NOT NULL,
	ecosystem TEXT NOT NULL DEFAULT '',
	package TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',
	to_version TEXT NOT NULL DEFAULT '',
	severity TEXT NOT NULL DEFAULT '',
	priority INTEGER NOT NULL DEFAULT 0,
	relevance TEXT NOT NULL DEFAULT '',
	kev INTEGER NOT NULL DEFAULT 0,
	opened_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS history_events_at ON history_events(at);
CREATE INDEX IF NOT EXISTS history_events_target ON history_events(target_id);
CREATE INDEX IF NOT EXISTS history_events_vuln ON history_events(vuln_id);
CREATE TABLE IF NOT EXISTS history_daily (
	day TEXT PRIMARY KEY,
	open INTEGER NOT NULL,
	relevant INTEGER NOT NULL,
	urgent INTEGER NOT NULL,
	kev INTEGER NOT NULL,
	fixable INTEGER NOT NULL
);
`

// MetaHistorySince : date de la première analyse suivie (avant, rien n'est connu).
const MetaHistorySince = "history_since"

// Genres d'événements de l'historique.
const (
	EventNew       = "new"       // la faille apparaît sur la cible
	EventFixed     = "fixed"     // le paquet a été mis à jour : la version touchée n'est plus là
	EventRemoved   = "removed"   // le paquet n'est plus installé sur la cible
	EventGone      = "gone"      // la cible n'existe plus (conteneur supprimé, machine retirée)
	EventWithdrawn = "withdrawn" // même paquet, même version : l'avis ne la touche plus
	EventTriage    = "triage"    // décision humaine (lue dans triage_log)
)

var eventLabels = map[string]string{
	EventNew: "nouvelle", EventFixed: "corrigée", EventRemoved: "paquet retiré", EventGone: "cible retirée", EventWithdrawn: "avis révisé",
	EventTriage: "décision", EventAdded: "cible ajoutée", EventWidened: "détection élargie", EventSeen: "vue",
	EventActionDone: "geste accompli", EventPROpened: "PR ouverte", EventPRMerged: "PR fusionnée", EventIntrusion: "signal d'intrusion",
	EventIntrusionDecision: "décision d'intrusion", EventArgonis: "Argonis mis à jour", EventScanFailed: "analyse en échec",
}

// EventLabel donne le libellé d'un genre d'événement.
func EventLabel(kind string) string { return cmp.Or(eventLabels[kind], kind) }

// Resolves dit si l'événement fait disparaître une faille.
func Resolves(kind string) bool {
	return kind == EventFixed || kind == EventRemoved || kind == EventGone || kind == EventWithdrawn
}

type historyKey struct{ target, vuln, eco, pkg string }

type historyRow struct {
	historyKey

	version, name, project, severity, relevance, opened string
	priority                                            int
	kev                                                 bool
	published                                           time.Time // parution de l'avis (constats présents seulement)
}

// sameRow : les colonnes suivies de la ligne sont identiques (rien à réécrire).
func (r *historyRow) sameRow(o *historyRow) bool {
	return r.version == o.version && r.name == o.name && r.project == o.project && r.severity == o.severity &&
		r.priority == o.priority && r.relevance == o.relevance && r.kev == o.kev && r.opened == o.opened
}

var timestampSuffix = regexp.MustCompile(`-\d{6,}(T\d{4,6}Z?)?$`)

// StableName retire le suffixe horodaté que Coolify ajoute à chaque déploiement
// ("<uuid>-123456789" ou "<uuid>-20261215T090115"), pour qu'une application garde la même
// cible.
func StableName(name string) string { return timestampSuffix.ReplaceAllString(name, "") }

// stableTargetID : l'identifiant qu'aurait une cible nommée avant que StableName ne connaisse
// le suffixe de son déploiement. Sert à la reconnaître sous son nouveau nom.
func stableTargetID(id string) string { return StableName(id) }

// RecordHistory compare les constats présents à ceux de l'analyse précédente et inscrit ce
// qui a changé. À la toute première analyse, il ne fait que retenir l'état : les constats
// déjà là ne sont pas des « nouvelles » failles.
func (s *Store) RecordHistory(ctx context.Context) error {
	sn, err := s.snap(ctx)
	if err != nil {
		return err
	}
	h := &historyRun{present: map[string]bool{}, installed: map[[3]string][]string{}}
	h.current(sn)
	h.folded = sn.folded
	// L'état précédent est lu avant la transaction (une seule connexion : on ne peut pas lire
	// à côté d'elle) ; seul le collecteur écrit cette table.
	if h.old, err = s.historyOpen(ctx, len(h.cur)); err != nil {
		return err
	}
	since, err := s.Meta(ctx, MetaHistorySince)
	if err != nil {
		return err
	}
	h.ts, h.first = now(), since == ""
	if err := h.loadTargets(ctx, s); err != nil {
		return err
	}
	h.skipWaiting()
	// Ce qui est installé maintenant ne sert qu'à dire pourquoi une faille a disparu : on ne
	// lit les paquets de toutes les cibles que s'il y en a une.
	if h.anyGone() {
		if err := s.loadInstalled(ctx, h.present, h.installed); err != nil {
			return err
		}
	}
	h.fixed = map[[2]string]bool{}
	gone, opened := h.planGone()
	if err := h.restoreOpened(ctx, s, opened); err != nil {
		return err
	}
	// Chaque constat qui change s'écrit d'un bloc (son événement et sa ligne), par lots : une
	// analyse qui fait apparaître des milliers de constats (premier envoi d'un secondaire) ne
	// tient pas le verrou d'écriture d'un seul tenant, et une écriture interrompue reste juste
	// (un constat déjà écrit ne sera pas compté deux fois, les autres le seront au passage suivant).
	ops := h.plan(gone, opened)
	h.addedTargets()
	if err := s.batched(ctx, len(ops), func(tx *sql.Tx, i int) error { return h.apply(ctx, tx, ops[i]) }); err != nil {
		return err
	}
	if err := s.recordActions(ctx, h, sn); err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO history_daily(day, open, relevant, urgent, kev, fixable) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(day) DO UPDATE SET open=excluded.open, relevant=excluded.relevant, urgent=excluded.urgent, kev=excluded.kev, fixable=excluded.fixable`,
			h.ts[:10], h.day.open, h.day.relevant, h.day.urgent, h.day.kev, h.day.fixable); err != nil {
			return err
		}
		if err := h.closeTargets(ctx, tx); err != nil || !h.first {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, MetaHistorySince, h.ts)
		return err
	})
}

// historyRun compare les constats présents (cur) à ceux de l'analyse précédente (old).
type historyRun struct {
	cur, old  map[historyKey]*historyRow
	day       dailyCounts
	present   map[string]bool        // cibles présentes
	installed map[[3]string][]string // cible, écosystème, paquet → versions installées
	folded    map[foldKey]bool       // avis groupés que leurs CVE remplacent
	ts        string                 // horodatage de ce passage
	first     bool                   // toute première analyse : on retient l'état sans rien inscrire

	// Voir history_targets.go.
	known             map[string]string  // cible suivie → date de sa disparition ("" : présente)
	stable            map[string]bool    // les mêmes, sous leur nom stable
	analysed, waiting map[string]bool    // cibles présentes : rapprochées, ou en attente de l'être
	version, before   string             // d'Argonis, au dernier rapprochement et au passage précédent
	fixed             map[[2]string]bool // cible, faille : corrigées à ce passage
	upgraded          bool               // elle a changé depuis le passage précédent
	last              time.Time          // passage précédent
	tallies           map[[2]string]*tally
	versions          map[[4]string]bool
}

// current lit les constats présents, une ligne par cible, faille et paquet, et compte ceux du jour.
func (h *historyRun) current(sn *snapshot) {
	h.cur = make(map[historyKey]*historyRow, len(sn.findings))
	sn.each(FindingFilter{All: true}, func(f *Finding) {
		k := historyKey{f.TargetID, f.VulnID, f.Ecosystem, f.Package}
		if r, ok := h.cur[k]; ok {
			if !strings.Contains(", "+r.version+", ", ", "+f.Version+", ") {
				r.version += ", " + f.Version
			}
			r.priority = max(r.priority, f.Priority)
			return
		}
		h.cur[k] = &historyRow{
			historyKey: k, version: f.Version, name: cmpName(f), project: cmp.Or(f.Project, f.CoolifyProject), severity: f.Severity,
			relevance: f.Relevance, priority: f.Priority, kev: f.KEV, published: f.Published,
		}
		if !f.Dismissed() {
			h.day.count(f)
		}
	})
}

type dailyCounts struct{ open, relevant, urgent, kev, fixable int }

// count ajoute un constat ouvert aux comptes du jour.
func (d *dailyCounts) count(f *Finding) {
	d.open++
	if f.Relevance != relevance.Relevant {
		return
	}
	d.relevant++
	if f.Priority >= 70 || f.KEV {
		d.urgent++
	}
	if f.KEV {
		d.kev++
	}
	if f.Fixed != "" {
		d.fixable++
	}
}

// historyOpen lit les constats ouverts à l'analyse précédente.
// size : le nombre de lignes attendu (celui du passage en cours, en général presque le même),
// pour ne pas faire grandir la table 17 fois en la remplissant.
func (s *Store) historyOpen(ctx context.Context, size int) (map[historyKey]*historyRow, error) {
	old := make(map[historyKey]*historyRow, size)
	err := s.each(ctx, `SELECT target_id, vuln_id, ecosystem, package, version, target_name, project, severity, priority, relevance, kev, opened_at FROM history_open`, func(rows *sql.Rows) error {
		r := &historyRow{}
		if err := rows.Scan(&r.target, &r.vuln, &r.eco, &r.pkg, &r.version, &r.name, &r.project, &r.severity, &r.priority, &r.relevance, &r.kev, &r.opened); err != nil {
			return err
		}
		old[r.historyKey] = r
		return nil
	})
	return old, err
}

// anyGone dit si un constat de l'analyse précédente a disparu.
func (h *historyRun) anyGone() bool {
	for k := range h.old {
		if _, still := h.cur[k]; !still {
			return true
		}
	}
	return false
}

// historyOp : ce qui s'écrit pour un constat.
type historyOp struct {
	key    historyKey
	row    *historyRow
	event  string // événement à inscrire ("" : aucun)
	cause  string // nouvelle : ce qui l'explique (Cause…)
	to     string // corrigée : version installée maintenant
	del    bool   // retirer la ligne (constat disparu)
	upsert bool   // écrire la ligne (constat apparu ou changé)
}

// plan compare les constats à ceux de l'analyse précédente. Seule la différence est écrite :
// d'une analyse à l'autre presque rien ne bouge, et réécrire toute la table coûtait plus que
// tout le reste. À la première analyse, l'état est retenu sans événement.
//
// Les constats présents s'écrivent avant les suppressions : pour une cible renommée, la ligne
// sous le nouveau nom (qui reprend la date d'apparition) existe avant que l'ancienne parte. Une
// écriture interrompue entre deux lots ne fait donc pas passer le constat pour nouveau.
func (h *historyRun) plan(gone []historyOp, opened map[historyKey]string) []historyOp {
	var ops []historyOp
	for k, r := range h.cur {
		op := historyOp{key: k, row: r}
		r.opened = opened[k]
		if r.opened == "" {
			r.opened = h.ts
			op.event, op.cause = h.appeared(r)
		}
		prev, had := h.old[k]
		op.upsert = !had || !prev.sameRow(r)
		if op.upsert || op.event != "" {
			ops = append(ops, op)
		}
	}
	return append(ops, gone...)
}

// planGone : les constats disparus, et la date d'apparition de ceux qui continuent.
func (h *historyRun) planGone() (ops []historyOp, opened map[historyKey]string) {
	opened = make(map[historyKey]string, len(h.old))
	for k, r := range h.old {
		if _, still := h.cur[k]; still {
			opened[k] = r.opened
			continue
		}
		op := historyOp{key: k, row: r, del: true}
		// Même cible sous son nom stable : le constat continue, ce n'est ni une correction
		// ni une nouvelle faille.
		if moved, ok := h.renamed(k); ok {
			if _, seen := opened[moved]; !seen {
				opened[moved] = r.opened
			}
		} else if !h.first && !h.folded[foldKey{k.eco, k.pkg, k.vuln}] {
			op.event, op.to = h.whyGone(k, r)
			if op.event == EventFixed || op.event == EventRemoved {
				h.fixed[[2]string{k.target, k.vuln}] = true
			}
		}
		ops = append(ops, op)
	}
	return ops, opened
}

// apply écrit un constat : son événement et sa ligne, ensemble.
func (h *historyRun) apply(ctx context.Context, tx *sql.Tx, op historyOp) error {
	if op.event != "" {
		if err := h.event(ctx, tx, op); err != nil {
			return err
		}
	}
	k, r := op.key, op.row
	switch {
	case op.del:
		_, err := tx.ExecContext(ctx, `DELETE FROM history_open WHERE target_id = ? AND vuln_id = ? AND ecosystem = ? AND package = ?`, k.target, k.vuln, k.eco, k.pkg)
		return err
	case op.upsert:
		_, err := tx.ExecContext(ctx, `INSERT INTO history_open(target_id, vuln_id, ecosystem, package, version, target_name, project, severity, priority, relevance, kev, opened_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, vuln_id, ecosystem, package) DO UPDATE SET version=excluded.version, target_name=excluded.target_name,
			project=excluded.project, severity=excluded.severity, priority=excluded.priority, relevance=excluded.relevance, kev=excluded.kev, opened_at=excluded.opened_at`,
			k.target, k.vuln, k.eco, k.pkg, r.version, r.name, r.project, r.severity, r.priority, r.relevance, r.kev, r.opened)
		return err
	}
	return nil
}

func (h *historyRun) event(ctx context.Context, tx *sql.Tx, op historyOp) error {
	r := op.row
	_, err := tx.ExecContext(ctx, `INSERT INTO history_events(at, kind, target_id, target_name, project, vuln_id, ecosystem, package, version, to_version, severity, priority, relevance, kev, opened_at, cause)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ts, op.event, r.target, r.name, r.project, r.vuln, r.eco, r.pkg, r.version, op.to, r.severity, r.priority, r.relevance, r.kev, r.opened, op.cause)
	return err
}

// renamed : la clé du même constat sous le nom stable de sa cible, s'il est encore là.
func (h *historyRun) renamed(k historyKey) (historyKey, bool) {
	moved := historyKey{stableTargetID(k.target), k.vuln, k.eco, k.pkg}
	if moved == k {
		return k, false
	}
	_, ok := h.cur[moved]
	return moved, ok
}

// whyGone : corrigée (et vers quelle version), cible disparue, paquet retiré, ou fiche
// retirée (la version installée n'a pas changé).
func (h *historyRun) whyGone(k historyKey, r *historyRow) (kind, to string) {
	vs := h.installed[[3]string{k.target, k.eco, k.pkg}]
	switch {
	case !h.present[k.target]:
		return EventGone, ""
	case len(vs) == 0:
		return EventRemoved, ""
	case slices.Contains(vs, r.version):
		return EventWithdrawn, ""
	}
	return EventFixed, strings.Join(vs, ", ")
}

func cmpName(f *Finding) string {
	if f.CoolifyName != "" {
		return f.CoolifyName
	}
	return f.TargetName
}

// HistoryEvent est une ligne du journal : une faille apparue ou disparue, ou une décision.
type HistoryEvent struct {
	At         time.Time
	Kind       string
	TargetID   string
	TargetName string
	Project    string
	VulnID     string
	Package    string
	Version    string
	ToVersion  string // corrigée : version installée maintenant
	Severity   string
	Priority   int
	Relevance  string
	KEV        bool
	OpenedAt   time.Time // apparition de la faille (disparition : depuis quand elle était là)
	Status     string    // décision : statut choisi
	Note       string    // décision : justification
	// Décision sur un geste entier (voir action_decisions.go) : son identifiant et son titre ;
	// l'événement n'a alors ni cible ni faille.
	ActionID, ActionTitle string
	// Cause : ce qui explique une nouvelle (CauseAdvisory, CausePackage) ou une cible ajoutée
	// (CauseBack) ; "" : inconnu.
	Cause string
	// Count, CountRelevant : les failles que compte l'événement (EventAdded, EventWidened), dont
	// pertinentes ; il ne nomme alors ni faille ni paquet.
	Count, CountRelevant int
}

// Label renvoie le libellé du genre d'événement.
func (e HistoryEvent) Label() string { return EventLabel(e.Kind) }

// Resolves dit si l'événement fait disparaître une faille.
func (e HistoryEvent) Resolves() bool { return Resolves(e.Kind) }

// Level renvoie le niveau de priorité au moment de l'événement.
func (e HistoryEvent) Level() string { return PriorityLevel(e.Priority) }

// Open renvoie depuis combien de temps la faille était là quand elle a disparu.
func (e HistoryEvent) Open() time.Duration {
	if e.OpenedAt.IsZero() || !e.Resolves() {
		return 0
	}
	return e.At.Sub(e.OpenedAt)
}

// HistoryFilter restreint le journal.
type HistoryFilter struct {
	Since    time.Time
	Until    time.Time // exclu (zéro : jusqu'à maintenant)
	Kind     string    // "", "resolved" (toutes les disparitions), "new", "triage" ou un genre précis
	Noise    bool      // bruit compris (par défaut : pertinentes seulement ; les décisions toujours)
	TargetID string
	VulnID   string // une seule faille (ses apparitions, disparitions et décisions)
	Query    string // cherché dans la faille (et ses CVE), le paquet, la cible, le projet, la justification
	Severity string
	KEV      bool   // exploitées en vrai seulement
	Node     string // machine
	Project  string
	Package  string // un paquet précis
	// Of : les événements réunis dans une entrée du journal (HistoryJournal), et eux seuls.
	Of     *HistoryGroup
	Offset int
	Limit  int

	only string // cibles du périmètre (tableau JSON), "" : toutes
}

// History renvoie le journal du périmètre sc, le plus récent d'abord : failles apparues et
// disparues, décisions de suivi. Restreint à un dossier ou une étiquette, il ne garde que
// les événements de leurs cibles (présentes ou retirées), sans les décisions sur un geste
// entier, qui n'appartiennent à aucune cible.
func (s *Store) History(ctx context.Context, sc Scope, f HistoryFilter) ([]HistoryEvent, bool, error) {
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return nil, false, err
	}
	if in != nil {
		f.only = idList(in)
	}
	return s.historyIn(ctx, f)
}

// span : la période, en bornes comparables à la colonne at.
func (f *HistoryFilter) span() (since, until string) {
	until = "9999"
	if !f.Since.IsZero() {
		since = f.Since.UTC().Format(time.RFC3339)
	}
	if !f.Until.IsZero() {
		until = f.Until.UTC().Format(time.RFC3339)
	}
	return since, until
}

// historyIn est History pour un filtre qui porte déjà son périmètre.
func (s *Store) historyIn(ctx context.Context, f HistoryFilter) ([]HistoryEvent, bool, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	var q []string
	var args []any
	if kinds := historyKinds(f.Kind); len(kinds) > 0 {
		cond, a := eventsQuery(f, kinds)
		q, args = append(q, cond), append(args, a...)
	}
	if (f.Kind == "" || f.Kind == EventTriage) && f.Severity == "" && !f.KEV && f.Package == "" {
		cond, a := triageQuery(f)
		q, args = append(q, cond), append(args, a...)
	}
	if len(q) == 0 {
		return nil, false, nil
	}
	args = append(args, limit+1, f.Offset)
	var out []HistoryEvent
	err := s.each(ctx, strings.Join(q, " UNION ALL ")+` ORDER BY 1 DESC LIMIT ? OFFSET ?`, func(r *sql.Rows) error {
		var e HistoryEvent
		var at, opened string
		if err := r.Scan(&at, &e.Kind, &e.TargetID, &e.TargetName, &e.Project, &e.VulnID, &e.Package, &e.Version, &e.ToVersion,
			&e.Severity, &e.Priority, &e.Relevance, &e.KEV, &opened, &e.Status, &e.Note, &e.ActionID, &e.ActionTitle, &e.Cause, &e.Count, &e.CountRelevant); err != nil {
			return err
		}
		e.At, e.OpenedAt = ParseTime(at), ParseTime(opened)
		out = append(out, e)
		return nil
	}, args...)
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, err
}

// KindResolved : le filtre de History qui prend toutes les disparitions.
const KindResolved = "resolved"

// historyKinds : les genres d'événements demandés ("" : tous ; « resolved » : les
// disparitions ; les décisions viennent d'une autre table).
func historyKinds(kind string) []string {
	switch kind {
	case "":
		return []string{EventNew, EventAdded, EventWidened, EventFixed, EventRemoved, EventGone, EventWithdrawn}
	case EventNew:
		return []string{EventNew, EventAdded, EventWidened}
	case KindResolved:
		return []string{EventFixed, EventRemoved, EventGone, EventWithdrawn}
	case EventTriage, KindOther:
		return nil
	}
	return []string{kind}
}

// eventsQuery : les failles apparues et disparues de la période.
func eventsQuery(f HistoryFilter, kinds []string) (string, []any) {
	where, args := f.eventsWhere(kinds)
	return `SELECT at, kind, target_id, target_name, project, vuln_id, package, version, to_version, severity, priority, relevance, kev, opened_at, '' AS status, '' AS note, '' AS action_id, '' AS action_title, cause, count, count_relevant
		FROM history_events WHERE ` + where, args
}

// inCVE : la faille est l'une de celles dont une CVE contient le motif (une fiche GHSA ou d'une
// distribution se cherche par son numéro CVE).
const inCVE = `vuln_id IN (SELECT vuln_id FROM vuln_cves WHERE cve LIKE ? ESCAPE '\')`

// eventsWhere : le filtre, sur les colonnes de history_events.
func (f *HistoryFilter) eventsWhere(kinds []string) (string, []any) {
	since, until := f.span()
	cond := `kind IN (` + strings.TrimSuffix(strings.Repeat("?,", len(kinds)), ",") + `) AND at >= ? AND at < ?`
	args := make([]any, 0, len(kinds)+4)
	for _, k := range kinds {
		args = append(args, k)
	}
	args = append(args, since, until)
	add := func(ok bool, c string, a ...any) {
		if ok {
			cond += ` AND ` + c
			args = append(args, a...)
		}
	}
	add(!f.Noise, `relevance = ?`, relevance.Relevant)
	add(f.TargetID != "", `target_id = ?`, f.TargetID)
	add(f.VulnID != "", `vuln_id = ?`, f.VulnID)
	add(f.Severity != "", `severity = ?`, f.Severity)
	add(f.KEV, `kev = 1`)
	add(f.Package != "", `package = ?`, f.Package)
	add(f.Project != "", `project = ?`, f.Project)
	add(f.Node != "", `substr(target_id, 1, length(?)) = ?`, f.Node+"/", f.Node+"/")
	add(f.only != "", `target_id IN (SELECT value FROM json_each(?))`, f.only)
	if g := f.Of; g != nil {
		add(true, `at = ? AND kind = ? AND cause = ?`, ts(g.At), g.Kind, g.Cause)
		add(g.TargetID != "", `target_id = ?`, g.TargetID)
		add(g.Package != "", `package = ? AND version = ? AND to_version = ?`, g.Package, g.Version, g.ToVersion)
		// Le noyau d'une machine a sa propre entrée.
		add(g.Package == "" && g.Kind != EventGone && strings.HasSuffix(g.TargetID, "/"+KindHost), `NOT (package = 'linux' OR package LIKE 'linux-%' AND package NOT LIKE 'linux-firmware%')`)
	}
	if f.Query != "" {
		p := likeAny(f.Query)
		add(true, `(vuln_id LIKE ? ESCAPE '\' OR package LIKE ? ESCAPE '\' OR target_name LIKE ? ESCAPE '\' OR target_id LIKE ? ESCAPE '\' OR project LIKE ? ESCAPE '\' OR `+inCVE+`)`, p, p, p, p, p, p)
	}
	return cond, args
}

// triageProject : le projet de la cible d'une décision, écrit comme sur les autres événements.
const triageProject = `COALESCE((SELECT o.project FROM history_open o WHERE o.target_id = l.target_id LIMIT 1), NULLIF(t.coolify_project, ''), t.project, '')`

// triageQuery : les décisions de suivi de la période.
func triageQuery(f HistoryFilter) (string, []any) {
	since, until := f.span()
	cond := `SELECT l.at, 'triage', l.target_id, COALESCE(NULLIF(t.coolify_name, ''), t.name, l.target_id), ` + triageProject + `, l.vuln_id, '', '', '', '', 0, '', 0, '', l.status, l.note, '', '', '', 0, 0
		FROM triage_log l LEFT JOIN targets t ON t.id = l.target_id WHERE l.at >= ? AND l.at < ?`
	args := []any{since, until}
	fleet := true // aucun filtre par cible ni par faille
	add := func(ok bool, c string, a ...any) {
		if ok {
			cond += ` AND ` + c
			args = append(args, a...)
			fleet = false
		}
	}
	add(f.VulnID != "", `l.vuln_id = ?`, f.VulnID)
	add(f.only != "", `l.target_id IN (SELECT value FROM json_each(?))`, f.only)
	add(f.TargetID != "", `l.target_id = ?`, f.TargetID)
	add(f.Project != "", triageProject+` = ?`, f.Project)
	add(f.Node != "", `substr(l.target_id, 1, length(?)) = ?`, f.Node+"/", f.Node+"/")
	p := likeAny(f.Query)
	if f.Query != "" {
		cond += ` AND (l.vuln_id LIKE ? ESCAPE '\' OR l.target_id LIKE ? ESCAPE '\' OR t.name LIKE ? ESCAPE '\' OR t.coolify_name LIKE ? ESCAPE '\' OR ` + triageProject + ` LIKE ? ESCAPE '\' OR l.note LIKE ? ESCAPE '\' OR l.` + inCVE + `)`
		args = append(args, p, p, p, p, p, p, p)
	}
	if !fleet {
		return cond, args
	}
	// Les décisions sur un geste entier, qui n'appartiennent à aucune cible.
	cond += ` UNION ALL SELECT at, 'triage', '', '', '', '', '', '', '', '', 0, '', 0, '', status, note, action_id, title, '', 0, 0
		FROM action_decision_log WHERE at >= ? AND at < ?`
	args = append(args, since, until)
	if f.Query != "" {
		cond += ` AND (title LIKE ? ESCAPE '\' OR note LIKE ? ESCAPE '\')`
		args = append(args, p, p)
	}
	return cond, args
}

// HistoryDay résume une journée.
type HistoryDay struct {
	Day         time.Time
	New         int    // failles pertinentes apparues
	NewSeverity string // la gravité la plus haute parmi elles
	Resolved    int    // failles pertinentes disparues
	Triaged     int    // décisions de suivi
	Added       int    // cibles ajoutées ou de retour : leurs failles ne comptent pas dans New
	Known       int    // failles pertinentes venues avec elles, ou qu'une nouvelle version d'Argonis reconnaît
	Open        int    // failles pertinentes ouvertes en fin de journée (-1 : inconnu)
	Urgent      int
}

// HistoryTotals compte les événements d'une période.
type HistoryTotals struct {
	New, Resolved, Fixed, Gone, Triaged int
	Added, Known                        int // comme HistoryDay
	Urgent                              int // failles urgentes ou exploitées disparues
}

// HistoryStats est le tableau de bord de l'historique.
type HistoryStats struct {
	Since           time.Time // début du suivi (zéro : pas encore d'analyse suivie)
	Today, Week     HistoryTotals
	Month           HistoryTotals
	Days            []HistoryDay // les derniers jours, du plus ancien au plus récent
	Open, Urgent    int          // pertinentes ouvertes, dont urgentes (dernier relevé)
	MedianFixAge    time.Duration
	OpenedThisWeek  int // apparues ces 7 jours et toujours ouvertes
	ResolvedAllTime int
}

// HistoryStats calcule les compteurs des derniers jours (pertinentes seulement) du périmètre
// sc. Restreint à un dossier ou une étiquette, il ne compte que les événements et décisions
// de leurs cibles ; le relevé quotidien des failles ouvertes, qui compte toute la flotte, n'y
// est pas lu : Open et Urgent viennent alors des constats du périmètre, les jours passés
// restent inconnus.
func (s *Store) HistoryStats(ctx context.Context, sc Scope, days int, loc *time.Location) (HistoryStats, error) {
	var st HistoryStats
	if loc == nil {
		loc = time.Local
	}
	in, err := s.targetsIn(ctx, sc)
	if err != nil {
		return st, err
	}
	q := statsScope{}
	if in != nil {
		q.only = idList(in)
	}
	if v, _ := s.Meta(ctx, MetaHistorySince); v != "" {
		st.Since = ParseTime(v)
	}
	w := newStatsWindow(&st, days, loc)
	fromS := w.start.UTC().Format(time.RFC3339)
	if w.month.Before(w.start) {
		fromS = w.month.UTC().Format(time.RFC3339)
	}
	if err := s.each(ctx, `SELECT at, kind, opened_at, priority, kev, severity, count_relevant FROM history_events WHERE relevance = ? AND at >= ?`+q.cond(), func(r *sql.Rows) error {
		var e statsEvent
		if err := r.Scan(&e.at, &e.kind, &e.opened, &e.prio, &e.kev, &e.sev, &e.count); err != nil {
			return err
		}
		w.event(e)
		return nil
	}, q.args(relevance.Relevant, fromS)...); err != nil {
		return st, err
	}
	decisions, args := q.decisions(fromS)
	if err := s.each(ctx, decisions, func(r *sql.Rows) error {
		var at string
		if err := r.Scan(&at); err != nil {
			return err
		}
		w.triage(ParseTime(at).In(loc))
		return nil
	}, args...); err != nil {
		return st, err
	}
	if in == nil {
		err = s.dailyOpen(ctx, &st, w)
	} else {
		err = s.scopedOpen(ctx, &st, sc)
	}
	if err != nil {
		return st, err
	}
	st.dropBefore(loc)
	if len(w.ages) > 0 {
		slices.Sort(w.ages)
		st.MedianFixAge = w.ages[len(w.ages)/2]
	}
	err = s.historyTotals(ctx, &st, w.week, q)
	return st, err
}

// dropBefore retire les jours d'avant le début du suivi : rien n'y est connu.
func (st *HistoryStats) dropBefore(loc *time.Location) {
	if st.Since.IsZero() {
		st.Days = nil
		return
	}
	since := st.Since.In(loc)
	day := time.Date(since.Year(), since.Month(), since.Day(), 0, 0, 0, 0, loc)
	st.Days = slices.DeleteFunc(st.Days, func(d HistoryDay) bool { return d.Day.Before(day) })
}

// statsScope restreint les compteurs aux cibles d'un périmètre.
type statsScope struct {
	only string // cibles (tableau JSON), "" : toute la flotte
}

// cond : la condition à ajouter à une requête sur une table qui a target_id.
func (q statsScope) cond() string {
	if q.only == "" {
		return ""
	}
	return ` AND target_id IN (SELECT value FROM json_each(?))`
}

// args : les arguments d'une requête suivie de cond.
func (q statsScope) args(a ...any) []any {
	if q.only != "" {
		a = append(a, q.only)
	}
	return a
}

// decisions : la requête des décisions depuis from. Celles sur un geste entier
// n'appartiennent à aucune cible : seulement pour toute la flotte.
func (q statsScope) decisions(from string) (string, []any) {
	if q.only != "" {
		return `SELECT at FROM triage_log WHERE at >= ?` + q.cond(), q.args(from)
	}
	return `SELECT at FROM triage_log WHERE at >= ? UNION ALL SELECT at FROM action_decision_log WHERE at >= ?`, []any{from, from}
}

// dailyOpen : les failles ouvertes de chaque jour, d'après le relevé quotidien de la flotte.
func (s *Store) dailyOpen(ctx context.Context, st *HistoryStats, w *statsWindow) error {
	return s.each(ctx, `SELECT day, relevant, urgent FROM history_daily WHERE day >= ? ORDER BY day`, func(r *sql.Rows) error {
		var day string
		var open, urgent int
		if err := r.Scan(&day, &open, &urgent); err != nil {
			return err
		}
		if i, ok := w.idx[day]; ok {
			st.Days[i].Open, st.Days[i].Urgent = open, urgent
		}
		st.Open, st.Urgent = open, urgent
		return nil
	}, w.start.AddDate(0, 0, -1).Format(time.DateOnly))
}

// scopedOpen : les failles ouvertes du périmètre, comptées sur ses constats comme le relevé
// quotidien les compte sur la flotte ; celles des soirs passés, à rebours de ses événements
// (ouvertes un soir : celles du lendemain soir, moins les apparues, plus les disparues du
// lendemain), depuis le début du suivi.
func (s *Store) scopedOpen(ctx context.Context, st *HistoryStats, sc Scope) error {
	sn, err := s.snapAll(ctx)
	if err != nil {
		return err
	}
	var day dailyCounts
	seen := map[historyKey]bool{}
	sn.inFolder(sc.Folder, sc.Label).each(FindingFilter{All: true}, func(f *Finding) {
		k := historyKey{f.TargetID, f.VulnID, f.Ecosystem, f.Package}
		if !seen[k] && !f.Dismissed() {
			day.count(f)
		}
		seen[k] = true
	})
	st.Open, st.Urgent = day.relevant, day.urgent
	if st.Since.IsZero() {
		return nil
	}
	open := st.Open
	for i := len(st.Days) - 1; i >= 0 && !st.Days[i].Day.AddDate(0, 0, 1).Before(st.Since); i-- {
		st.Days[i].Open = max(open, 0)
		open += st.Days[i].Resolved - st.Days[i].New
	}
	return nil
}

// historyTotals : les failles apparues cette semaine et toujours ouvertes, et toutes celles
// disparues depuis le début du suivi.
func (s *Store) historyTotals(ctx context.Context, st *HistoryStats, week time.Time, q statsScope) error {
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_open WHERE relevance = ? AND opened_at >= ? AND opened_at > ?`+q.cond(),
		q.args(relevance.Relevant, week.UTC().Format(time.RFC3339), st.Since.UTC().Format(time.RFC3339))...).Scan(&st.OpenedThisWeek); err != nil {
		return err
	}
	return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_events WHERE relevance = ? AND kind IN (?, ?, ?, ?)`+q.cond(),
		q.args(relevance.Relevant, EventFixed, EventRemoved, EventGone, EventWithdrawn)...).Scan(&st.ResolvedAllTime)
}

// statsWindow range les événements des derniers jours : par jour, et dans les totaux du
// jour, de la semaine et du mois.
type statsWindow struct {
	st                        *HistoryStats
	loc                       *time.Location
	idx                       map[string]int // jour → index dans st.Days
	start, today, week, month time.Time
	ages                      []time.Duration // durées de vie des failles disparues
}

func newStatsWindow(st *HistoryStats, days int, loc *time.Location) *statsWindow {
	nowT := time.Now().In(loc)
	today := time.Date(nowT.Year(), nowT.Month(), nowT.Day(), 0, 0, 0, 0, loc)
	w := &statsWindow{
		st: st, loc: loc, idx: map[string]int{}, start: today.AddDate(0, 0, -(days - 1)),
		today: today, week: today.AddDate(0, 0, -6), month: today.AddDate(0, 0, -29),
	}
	st.Days = make([]HistoryDay, days)
	for i := range st.Days {
		d := w.start.AddDate(0, 0, i)
		st.Days[i] = HistoryDay{Day: d, Open: -1}
		w.idx[d.Format(time.DateOnly)] = i
	}
	return w
}

// add applique apply aux totaux des périodes qui contiennent t.
func (w *statsWindow) add(t time.Time, apply func(*HistoryTotals)) {
	if !t.Before(w.today) {
		apply(&w.st.Today)
	}
	if !t.Before(w.week) {
		apply(&w.st.Week)
	}
	if !t.Before(w.month) {
		apply(&w.st.Month)
	}
}

// day : la journée de t, si elle est affichée.
func (w *statsWindow) day(t time.Time) (*HistoryDay, bool) {
	i, ok := w.idx[t.Format(time.DateOnly)]
	if !ok {
		return nil, false
	}
	return &w.st.Days[i], true
}

// statsEvent est une ligne de history_events, réduite à ce que les compteurs lisent.
type statsEvent struct {
	at, kind, opened, sev string
	prio, count           int
	kev                   bool
}

func (w *statsWindow) event(e statsEvent) {
	t := ParseTime(e.at).In(w.loc)
	d, inRange := w.day(t)
	switch {
	case e.kind == EventNew:
		w.add(t, func(x *HistoryTotals) { x.New++ })
		if inRange {
			d.New++
			if d.NewSeverity == "" || osv.SeverityRank(e.sev) < osv.SeverityRank(d.NewSeverity) {
				d.NewSeverity = e.sev
			}
		}
	case e.kind == EventAdded || e.kind == EventWidened:
		added := btoi(e.kind == EventAdded)
		w.add(t, func(x *HistoryTotals) { x.Added, x.Known = x.Added+added, x.Known+e.count })
		if inRange {
			d.Added, d.Known = d.Added+added, d.Known+e.count
		}
	case Resolves(e.kind):
		w.add(t, func(x *HistoryTotals) { x.resolved(e) })
		if inRange {
			d.Resolved++
		}
		if o := ParseTime(e.opened); !o.IsZero() {
			w.ages = append(w.ages, ParseTime(e.at).Sub(o))
		}
	}
}

// resolved compte une disparition : corrigée ou cible disparue, urgente ou non.
func (x *HistoryTotals) resolved(e statsEvent) {
	x.Resolved++
	if e.kind == EventGone {
		x.Gone++
	} else {
		x.Fixed++
	}
	if e.prio >= 70 || e.kev {
		x.Urgent++
	}
}

func (w *statsWindow) triage(t time.Time) {
	w.add(t, func(x *HistoryTotals) { x.Triaged++ })
	if d, ok := w.day(t); ok {
		d.Triaged++
	}
}

// loadInstalled remplit present (la cible est-elle encore là) et installed (versions installées
// de chaque paquet de chaque cible).
func (s *Store) loadInstalled(ctx context.Context, present map[string]bool, installed map[[3]string][]string) error {
	return s.each(ctx, `SELECT t.id, t.present, p.ecosystem, p.name, p.version FROM targets t LEFT JOIN packages p ON p.source = t.source`, func(r *sql.Rows) error {
		var id string
		var pres bool
		var eco, name, ver sql.NullString
		if err := r.Scan(&id, &pres, &eco, &name, &ver); err != nil {
			return err
		}
		present[id] = pres
		if pres && name.Valid {
			k := [3]string{id, eco.String, name.String}
			if !slices.Contains(installed[k], ver.String) {
				installed[k] = append(installed[k], ver.String)
			}
		}
		return nil
	})
}
