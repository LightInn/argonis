package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Contrôles d'intrusion : la référence (ce qui était là quand l'utilisateur l'a validée),
// les signaux (ce qui s'en écarte, ou ce qui est toujours anormal) et le dernier passage de
// chaque machine. Aucun secret n'est stocké : seulement des noms, des empreintes de contenu
// ou de clés publiques et des adresses.

const intrusionSchema = `
CREATE TABLE IF NOT EXISTS intrusion_checks (
	node TEXT NOT NULL,
	check_id TEXT NOT NULL,
	seeded_at TEXT NOT NULL,
	validated_at TEXT NOT NULL DEFAULT '',
	scope INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node, check_id)
);
CREATE TABLE IF NOT EXISTS intrusion_baselines (
	node TEXT NOT NULL,
	check_id TEXT NOT NULL,
	key TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	title TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	size INTEGER NOT NULL DEFAULT 0,
	mtime TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	validated_at TEXT NOT NULL DEFAULT '',
	expected INTEGER NOT NULL DEFAULT 0,
	reason TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	package TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (node, check_id, key)
);
CREATE TABLE IF NOT EXISTS intrusion_signals (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	node TEXT NOT NULL,
	check_id TEXT NOT NULL,
	key TEXT NOT NULL,
	change TEXT NOT NULL,
	severity TEXT NOT NULL,
	title TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	fp TEXT NOT NULL DEFAULT '',
	path TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'open',
	status_note TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	closed_at TEXT NOT NULL DEFAULT '',
	before TEXT NOT NULL DEFAULT '',
	after TEXT NOT NULL DEFAULT '',
	package TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	UNIQUE (node, check_id, key, change)
);
CREATE TABLE IF NOT EXISTS intrusion_runs (
	node TEXT PRIMARY KEY,
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL,
	ok INTEGER NOT NULL,
	incomplete INTEGER NOT NULL DEFAULT 0,
	unreadable TEXT NOT NULL DEFAULT '{}',
	unavailable TEXT NOT NULL DEFAULT '{}',
	skipped TEXT NOT NULL DEFAULT '[]',
	files INTEGER NOT NULL DEFAULT 0,
	bytes INTEGER NOT NULL DEFAULT 0,
	cpu_ms INTEGER NOT NULL DEFAULT 0,
	message TEXT NOT NULL DEFAULT ''
);
`

// IntrusionObs est ce qu'un contrôle a observé (voir paquet intrusion). Kind : "rule" ou "state".
type IntrusionObs struct {
	Check, Key, Kind, Severity, Title, Detail, Fingerprint, Path string
	Size                                                         int64
	ModTime                                                      time.Time
	// Expected : élément démontrablement d'origine ; Reason dit pourquoi, ou ce qui mérite un
	// regard. Gardés dans la référence en attente pour aider à la relire.
	Expected bool
	Reason   string
	Package  string // paquet qui livre ce fichier, s'il est connu
	Program  string // pour un port, le programme qui l'écoute (intrusion.Observation), hors de l'empreinte
	Settles  string // clé de la règle que cet état règle : son signal ouvert se clôt avec Reason (intrusion.Observation)
	Inert    bool   // ne donne par lui-même aucun accès (voir intrusion.Observation)
	Since    int    // périmètre depuis lequel ce genre d'élément est suivi (intrusion.Observation)
}

// IntrusionSignal est un écart à la référence ou une règle absolue enfreinte.
// Change : rule, added, modified ou removed.
type IntrusionSignal struct {
	ID                                        int64
	Node, Check, Key, Change, Severity, Title string
	Detail, Status, StatusNote                string
	FirstSeen, LastSeen                       time.Time
	Closed                                    bool
	// Écart à la référence : ce qu'elle contenait et ce que la machine contient, lisibles
	// (« absent » d'un côté pour un ajout ou un retrait), et le paquet qui livre le fichier
	// s'il est connu.
	Before, After, Package string
	Path                   string
	// Program : pour un port, le programme qui l'écoute, tel que le dernier passage l'a lu.
	Program string
	// AcceptedAt : règle écartée avec sa justification (StatusNote), depuis quand ; elle est close
	// tant que l'élément ne change pas (intrusion_accept.go). Zéro sinon. DecidedBy : par qui.
	AcceptedAt time.Time
	DecidedBy  string
	// Same : autres machines où le même élément est encore signalé (même clé, même contenu).
	Same []string

	fp string
}

// Active : le signal attend encore quelqu'un. Seuls ceux-là comptent dans un badge, un résumé ou
// une alerte.
func (g IntrusionSignal) Active() bool {
	return !g.Closed && (g.Status == StatusOpen || g.Status == StatusInProgress)
}

// IntrusionRun est le dernier passage d'une machine et ce qu'il a coûté.
type IntrusionRun struct {
	Node                  string
	StartedAt, FinishedAt time.Time
	OK, Incomplete        bool
	Unreadable            map[string]string
	Unavailable           map[string]string // contrôles indisponibles sur cette machine : n'empêchent pas de la dire saine
	Skipped               []string
	Files, Bytes, CPUms   int64
	Message               string
}

// IntrusionNode résume une machine : dernier passage et état de sa référence.
type IntrusionNode struct {
	Node      string
	LastRun   *IntrusionRun
	Baseline  bool // une référence existe (validée ou non)
	Validated bool // elle est validée en entier
	// Monitored : la machine est surveillée (chaque contrôle a sa référence validée), même si
	// des éléments laissés de côté attendent encore (Pending) : ceux-là signalent s'ils changent.
	Monitored bool
	Pending   int // éléments en attente de validation
	// Uncontrolled : machine de la flotte (un secondaire) dont aucun passage n'est arrivé, et
	// pourquoi. Elle est listée pour n'être jamais lue comme « rien à signaler » : non vérifiée.
	Uncontrolled string
}

// BaselineEntry est un élément de la référence. Expected : démontrablement d'origine (fichier
// d'un paquet non modifié, compte système sans shell ni mot de passe) ; Reason dit pourquoi, ou
// ce qui mérite un regard. Ni l'un ni l'autre n'entre dans PendingDigest.
type BaselineEntry struct {
	Check, Key, Title, Fingerprint, Path string
	Validated, Expected                  bool
	Reason                               string
	Package                              string // paquet qui livre le fichier, s'il est connu
	Program                              string // pour un port, le programme qui l'écoute ; hors de PendingDigest
}

// FileStamp : ce qu'on retient d'un fichier suivi pour ne pas le relire s'il n'a pas bougé.
type FileStamp struct {
	Fingerprint string
	Size        int64
	ModTime     time.Time
}

var intrusionStatuses = map[string]bool{StatusOpen: true, "in_progress": true, "accepted": true, "false_positive": true}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// RecordIntrusion enregistre le résultat d'un passage. ran : contrôles terminés (valeur : la
// disparition d'une clé est-elle un changement ?). Un contrôle absent de ran n'ouvre ni ne ferme rien.
// Renvoie les signaux apparus (ou réapparus) à ce passage.
func (s *Store) RecordIntrusion(ctx context.Context, node string, ran map[string]bool, obs []IntrusionObs, now time.Time) ([]IntrusionSignal, error) {
	return s.RecordIntrusionScoped(ctx, node, ran, nil, obs, now)
}

// RecordIntrusionScoped est RecordIntrusion avec le périmètre de chaque contrôle (scopes,
// intrusion.Check.Scope). Quand un contrôle validé suit désormais plus d'éléments qu'au moment
// où sa référence a été dressée (une mise à jour d'Argonis), ce qu'il voit pour la première fois
// ne peut pas être un écart à une référence qui ne pouvait pas le contenir : ces éléments vont
// dans la liste à relire, comme à la mise en route, sans signal. Ensuite, la règle ordinaire.
// Un contrôle absent de scopes garde son périmètre.
func (s *Store) RecordIntrusionScoped(ctx context.Context, node string, ran map[string]bool, scopes map[string]int, obs []IntrusionObs, now time.Time) ([]IntrusionSignal, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	by := map[string][]IntrusionObs{}
	for _, o := range obs {
		by[o.Check] = append(by[o.Check], o)
	}
	ids := make([]string, 0, len(ran))
	for id := range ran {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var fresh []IntrusionSignal
	for _, id := range ids {
		var rules, states []IntrusionObs
		for _, o := range by[id] {
			if o.Kind == ChangeRule {
				rules = append(rules, o)
			} else {
				states = append(states, o)
			}
		}
		f1, err := recordRules(ctx, tx, node, id, rules, settledBy(states), ts(now))
		if err != nil {
			return nil, err
		}
		scope, known := scopes[id]
		f2, err := recordStates(ctx, tx, node, id, ran[id], checkScope{scope, known}, states, ts(now))
		if err != nil {
			return nil, err
		}
		fresh = append(fresh, f1...)
		fresh = append(fresh, f2...)
	}
	return fresh, tx.Commit()
}

// upsertSignal ouvre le signal, le rouvre s'il était clos, ou le rafraîchit. fresh : nouveau ou rouvert.
func upsertSignal(ctx context.Context, tx *sql.Tx, node, check, key, change, sev, title, detail, fp, path, now string, d delta) (IntrusionSignal, bool, error) {
	sig := IntrusionSignal{
		Node: node, Check: check, Key: key, Change: change, Severity: sev, Title: title, Detail: detail, Status: StatusOpen,
		FirstSeen: parseTS(now), LastSeen: parseTS(now), Before: d.before, After: d.after, Package: d.pkg, Path: path, Program: d.program,
	}
	var id int64
	var closed string
	err := tx.QueryRowContext(ctx, `SELECT id, closed_at FROM intrusion_signals WHERE node=? AND check_id=? AND key=? AND change=?`,
		node, check, key, change).Scan(&id, &closed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.ExecContext(ctx, `INSERT INTO intrusion_signals(node,check_id,key,change,severity,title,detail,fp,path,first_seen,last_seen,before,after,package,reason,program) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			node, check, key, change, sev, title, detail, fp, path, now, now, d.before, d.after, d.pkg, d.reason, d.program)
		if err != nil {
			return sig, false, err
		}
		sig.ID, _ = res.LastInsertId()
		return sig, true, nil
	case err != nil:
		return sig, false, err
	}
	sig.ID = id
	if closed != "" {
		_, err = tx.ExecContext(ctx, `UPDATE intrusion_signals SET severity=?,title=?,detail=?,fp=?,path=?,status='open',status_note='',decided_by='',accepted_at='',accepted_fp='',first_seen=?,last_seen=?,closed_at='',
			before=?,after=?,package=?,reason=?,program=? WHERE id=?`,
			sev, title, detail, fp, path, now, now, d.before, d.after, d.pkg, d.reason, d.program, id)
		return sig, true, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE intrusion_signals SET severity=?,title=?,detail=?,fp=?,path=?,last_seen=?,before=?,after=?,package=?,reason=?,program=? WHERE id=?`,
		sev, title, detail, fp, path, now, d.before, d.after, d.pkg, d.reason, d.program, id)
	return sig, false, err
}

// delta : ce qu'un écart change, lisible (avant, après), le paquet qui livre le fichier s'il
// est connu, la raison observée (reprise dans la référence si l'écart est accepté) et, pour un
// port, le programme qui l'écoute.
type delta struct{ before, after, pkg, reason, program string }

// absent : ce que montre un côté d'un ajout ou d'un retrait.
const absent = "absent"

// describe dit un état en une ligne : ce qu'en dit le contrôle (detail), son origine ou ce
// qui mérite un regard (reason), et pour un fichier sa taille et sa date.
func describe(detail, reason, path string, size int64, mtime string) string {
	var parts []string
	for _, p := range []string{detail, reason} {
		if p != "" && !slices.Contains(parts, p) {
			parts = append(parts, p)
		}
	}
	if path != "" && size > 0 {
		f := fmt.Sprintf("%d octets", size)
		if t := parseTS(mtime); !t.IsZero() {
			f += ", modifié le " + t.UTC().Format("02/01/2006 à 15:04") + " UTC"
		}
		parts = append(parts, f)
	}
	return strings.Join(parts, " · ")
}

// closeStale ferme les signaux ouverts de ce contrôle (changements donnés) qui ne sont plus d'actualité.
// settledBy : règle → pourquoi elle ne vaut plus, d'après les états qui la règlent (Settles).
func settledBy(states []IntrusionObs) map[string]string {
	out := map[string]string{}
	for _, o := range states {
		if o.Settles != "" {
			out[o.Settles] = o.Reason
		}
	}
	return out
}

// closeStale clôt les signaux ouverts du contrôle qui n'ont plus lieu. settled : pour une règle,
// pourquoi elle ne vaut plus, gardé comme note du signal clos (son historique).
func closeStale(ctx context.Context, tx *sql.Tx, node, check string, rule bool, keep map[string]bool, settled map[string]string, now string) error {
	q := `SELECT id, key, change FROM intrusion_signals WHERE node=? AND check_id=? AND closed_at='' AND change`
	if rule {
		q += `='rule'`
	} else {
		q += `!='rule'`
	}
	stale := map[int64]string{} // signal → note de clôture ("" : aucune)
	if err := eachRow(ctx, tx, func(rows *sql.Rows) error {
		var id int64
		var key, change string
		if err := rows.Scan(&id, &key, &change); err != nil {
			return err
		}
		if !keep[key+"\x00"+change] {
			stale[id] = ""
			if r, ok := settled[key]; ok && rule {
				stale[id] = "clos seul : " + r
			}
		}
		return nil
	}, q, node, check); err != nil {
		return err
	}
	for id, note := range stale {
		if err := closeSignal(ctx, tx, id, note, now); err != nil {
			return err
		}
	}
	return nil
}

// closeSignal clôt un signal ; note, si elle n'est pas vide, dit pourquoi dans son suivi.
func closeSignal(ctx context.Context, tx *sql.Tx, id int64, note, now string) error {
	q, args := `UPDATE intrusion_signals SET closed_at=? WHERE id=?`, []any{now, id}
	if note != "" {
		// La note s'ajoute à celle d'une décision (la justification d'un risque accepté), sans
		// la remplacer.
		q = `UPDATE intrusion_signals SET closed_at=?,
			status_note = CASE WHEN status_note = '' THEN ? ELSE status_note || ' · ' || ? END WHERE id=?`
		args = []any{now, note, note, id}
	}
	_, err := tx.ExecContext(ctx, q, args...)
	return err
}

func recordRules(ctx context.Context, tx *sql.Tx, node, check string, rules []IntrusionObs, settled map[string]string, now string) ([]IntrusionSignal, error) {
	var fresh []IntrusionSignal
	keep := map[string]bool{}
	accepted, err := acceptedRules(ctx, tx, node, check)
	if err != nil {
		return nil, err
	}
	for _, o := range rules {
		a, was := accepted[o.Key]
		delete(accepted, o.Key)
		if was && a.holds(o) {
			if err := a.keep(ctx, tx, o, now); err != nil {
				return nil, err
			}
			continue
		}
		keep[o.Key+"\x00rule"] = true
		sig, isNew, err := openRule(ctx, tx, node, check, o, a, now)
		if err != nil {
			return nil, err
		}
		if isNew {
			fresh = append(fresh, sig)
		}
	}
	if err := dropAcceptances(ctx, tx, accepted, settled, now); err != nil {
		return nil, err
	}
	return fresh, closeStale(ctx, tx, node, check, true, keep, settled, now)
}

// openRule ouvre (ou garde ouvert) le signal d'une règle ; a : l'acceptation qui ne vaut plus, s'il
// y en avait une.
func openRule(ctx context.Context, tx *sql.Tx, node, check string, o IntrusionObs, a ruleAcceptance, now string) (IntrusionSignal, bool, error) {
	sig, isNew, err := upsertSignal(ctx, tx, node, check, o.Key, ChangeRule, o.Severity, o.Title, o.Detail, ruleFingerprint(o), o.Path, now, delta{pkg: o.Package, program: o.Program})
	if err == nil && a.id != 0 {
		sig.StatusNote, err = a.reopened(ctx, tx, o)
	}
	return sig, isNew, err
}

type baseRow struct {
	fp, title, path, detail, reason, pkg, mtime, program string
	size                                                 int64
	pending                                              bool // à relire, pas encore validée
	gone                                                 bool // à relire, disparue avant la validation
}

// describe : l'état validé ; sans rien de lisible (référence d'avant ces champs), il le dit.
func (r baseRow) describe() string {
	return cmp.Or(describe(r.detail, r.reason, r.path, r.size, r.mtime), "présent, tel que validé")
}

func obsDescribe(o IntrusionObs) string {
	return describe(o.Detail, o.Reason, o.Path, o.Size, mtimeOf(o))
}

// checkScope : le périmètre courant d'un contrôle, s'il est connu.
type checkScope struct {
	n     int
	known bool
}

func recordStates(ctx context.Context, tx *sql.Tx, node, check string, removal bool, scope checkScope, states []IntrusionObs, now string) ([]IntrusionSignal, error) {
	st := stateCheck{tx: tx, node: node, check: check, now: now, keep: map[string]bool{}, obs: map[string]IntrusionObs{}, scope: scope}
	pending, err := st.pending(ctx)
	if err != nil {
		return nil, err
	}
	if st.rows, err = st.baseline(ctx); err != nil {
		return nil, err
	}
	for _, o := range states {
		st.obs[o.Key] = o
	}
	if pending {
		return nil, st.seed(ctx)
	}
	if err := st.compare(ctx); err != nil {
		return nil, err
	}
	if err := st.pendingGone(ctx, removal); err != nil {
		return nil, err
	}
	if removal {
		if err := st.removed(ctx); err != nil {
			return nil, err
		}
	}
	return st.fresh, closeStale(ctx, tx, node, check, false, st.keep, nil, now)
}

// stateCheck compare l'état observé d'un contrôle (obs) à sa référence (rows).
type stateCheck struct {
	tx               *sql.Tx
	node, check, now string
	scope            checkScope
	prior            int // périmètre sur lequel la référence a été dressée
	rows             map[string]baseRow
	obs              map[string]IntrusionObs
	keep             map[string]bool // signaux encore d'actualité (clé, genre)
	fresh            []IntrusionSignal
}

// pending : la référence est à construire (en attente de validation) ou à comparer. Il note
// aussi le périmètre courant du contrôle, et si la référence validée a été dressée sur un
// périmètre plus étroit (widened).
func (st *stateCheck) pending(ctx context.Context) (bool, error) {
	var validatedAt string
	var scope int
	err := st.tx.QueryRowContext(ctx, `SELECT validated_at, scope FROM intrusion_checks WHERE node=? AND check_id=?`, st.node, st.check).Scan(&validatedAt, &scope)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, err := st.tx.ExecContext(ctx, `INSERT INTO intrusion_checks(node,check_id,seeded_at,scope) VALUES(?,?,?,?)`, st.node, st.check, st.now, st.scope.n)
		return true, err
	case err != nil:
		return false, err
	}
	st.prior = scope
	if st.scope.known && scope != st.scope.n {
		if _, err := st.tx.ExecContext(ctx, `UPDATE intrusion_checks SET scope=? WHERE node=? AND check_id=?`, st.scope.n, st.node, st.check); err != nil {
			return false, err
		}
	}
	return validatedAt == "", nil
}

func (st *stateCheck) baseline(ctx context.Context) (map[string]baseRow, error) {
	rows := map[string]baseRow{}
	err := eachRow(ctx, st.tx, func(rs *sql.Rows) error {
		var k string
		var r baseRow
		var validatedAt string
		if err := rs.Scan(&k, &r.fp, &r.title, &r.path, &r.detail, &r.reason, &r.pkg, &r.size, &r.mtime, &validatedAt, &r.gone, &r.program); err != nil {
			return err
		}
		r.pending = validatedAt == ""
		rows[k] = r
		return nil
	}, `SELECT key, fingerprint, title, path, detail, reason, package, size, mtime, validated_at, gone, program FROM intrusion_baselines WHERE node=? AND check_id=?`, st.node, st.check)
	return rows, err
}

func mtimeOf(o IntrusionObs) string {
	if o.ModTime.IsZero() {
		return ""
	}
	return ts(o.ModTime)
}

// seed construit la référence en attente : elle suit ce que la machine contient, sans signal.
func (st *stateCheck) seed(ctx context.Context) error {
	for k, o := range st.obs {
		if err := st.seedRow(ctx, k, o); err != nil {
			return err
		}
	}
	for k := range st.rows {
		if _, ok := st.obs[k]; !ok {
			if err := st.dropPending(ctx, k); err != nil {
				return err
			}
		}
	}
	return nil
}

// seedRow met l'élément dans la référence en attente (à relire), sans signal.
func (st *stateCheck) seedRow(ctx context.Context, k string, o IntrusionObs) error {
	_, err := st.tx.ExecContext(ctx, `INSERT INTO intrusion_baselines(node,check_id,key,fingerprint,title,path,size,mtime,first_seen,expected,reason,detail,package,program) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node,check_id,key) DO UPDATE SET fingerprint=excluded.fingerprint,title=excluded.title,path=excluded.path,size=excluded.size,mtime=excluded.mtime,
		expected=excluded.expected,reason=excluded.reason,detail=excluded.detail,package=excluded.package,program=excluded.program`,
		st.node, st.check, k, o.Fingerprint, o.Title, o.Path, o.Size, mtimeOf(o), st.now, b2i(o.Expected), o.Reason, o.Detail, o.Package, o.Program)
	return err
}

// dropPending retire de la référence en attente un élément qui a disparu avant d'être validé.
func (st *stateCheck) dropPending(ctx context.Context, k string) error {
	_, err := st.tx.ExecContext(ctx, `DELETE FROM intrusion_baselines WHERE node=? AND check_id=? AND key=? AND validated_at=''`, st.node, st.check, k)
	return err
}

// pendingGone : un élément à relire (contrôle déjà validé, périmètre élargi) a disparu avant
// d'être validé. Il sort de la liste à relire : on ne fait pas valider ce qui n'existe plus.
// Si le contrôle suit les disparitions, sa ligne reste dans la référence, marquée, pour que le
// signal « Disparu » reste ouvert jusqu'à ce que l'utilisateur le règle ; sinon elle est ôtée.
// Revenu, il retourne dans la liste (compare).
func (st *stateCheck) pendingGone(ctx context.Context, removal bool) error {
	for k, r := range st.rows {
		if _, ok := st.obs[k]; ok || !r.pending || r.gone {
			continue
		}
		var err error
		if removal {
			_, err = st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET gone=1 WHERE node=? AND check_id=? AND key=?`, st.node, st.check, k)
		} else {
			err = st.dropPending(ctx, k)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// open ouvre (ou garde ouvert) un signal.
func (st *stateCheck) open(ctx context.Context, key, change, sev, title, detail, fp, path string, d delta) error {
	st.keep[key+"\x00"+change] = true
	sig, isNew, err := upsertSignal(ctx, st.tx, st.node, st.check, key, change, sev, title, detail, fp, path, st.now, d)
	if isNew {
		st.fresh = append(st.fresh, sig)
	}
	return err
}

// compare signale ce qui est nouveau ou modifié par rapport à la référence validée.
func (st *stateCheck) compare(ctx context.Context) error {
	for k, o := range st.obs {
		r, ok := st.rows[k]
		if ok && r.gone { // revenu avant la validation : de nouveau à relire
			if _, err := st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET gone=0 WHERE node=? AND check_id=? AND key=?`, st.node, st.check, k); err != nil {
				return err
			}
		}
		var err error
		switch {
		case !ok && o.Since > st.prior:
			// Un genre d'élément que la référence ne pouvait pas contenir (suivi depuis une
			// mise à jour) : il va dans la liste à relire, sans signal. Le contenu vu à ce
			// passage lui sert de référence provisoire : un changement avant la validation est
			// un écart ordinaire, la machine restant surveillée.
			err = st.seedRow(ctx, k, o)
		case !ok:
			err = st.open(ctx, k, "added", addedSeverity(o), "Nouveau : "+o.Title, o.Detail, o.Fingerprint, o.Path,
				delta{absent, obsDescribe(o), o.Package, o.Reason, o.Program})
		case r.fp != o.Fingerprint && o.Expected && o.Package != "":
			err = st.upgraded(ctx, k, o)
		case r.fp != o.Fingerprint:
			err = st.open(ctx, k, "modified", o.Severity, "Modifié : "+o.Title, o.Detail, o.Fingerprint, o.Path,
				delta{r.describe(), changedDescribe(r, o), cmp.Or(o.Package, r.pkg), o.Reason, o.Program})
		case r.pending:
			// Pas encore validé, identique : son classement suit celui du contrôle (une version
			// plus récente reconnaît ce qu'une ancienne laissait à regarder), sans toucher à
			// sa référence provisoire. Sans cela, une liste dressée avant le classement le
			// resterait : tout « à regarder », chacun seul, rien d'attendu.
			err = st.reclassify(ctx, k, o)
		default:
			err = st.refresh(ctx, k, r, o)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// refresh : un élément validé, identique. Pour un fichier, sa taille et sa date sont
// rafraîchies (il ne sera pas relu) ; pour un port, le programme qui l'écoute suit la machine,
// sans signal.
func (st *stateCheck) refresh(ctx context.Context, k string, r baseRow, o IntrusionObs) error {
	var err error
	switch {
	case o.Path != "":
		_, err = st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET size=?, mtime=? WHERE node=? AND check_id=? AND key=?`, o.Size, mtimeOf(o), st.node, st.check, k)
	case o.Program != r.program:
		_, err = st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET program=? WHERE node=? AND check_id=? AND key=?`, o.Program, st.node, st.check, k)
	}
	return err
}

// reclassify met à jour le classement d'un élément en attente (attendu, raison, détail,
// paquet) et, pour un fichier, sa taille et sa date. Un fichier que le passage n'a pas relu
// (inchangé, pris dans le cache) n'a pas de raison : il garde la sienne.
func (st *stateCheck) reclassify(ctx context.Context, key string, o IntrusionObs) error {
	if o.Path != "" && o.Reason == "" {
		_, err := st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET size=?, mtime=? WHERE node=? AND check_id=? AND key=?`, o.Size, mtimeOf(o), st.node, st.check, key)
		return err
	}
	_, err := st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET expected=?, reason=?, detail=?, package=?, size=?, mtime=?, program=? WHERE node=? AND check_id=? AND key=?`,
		b2i(o.Expected), o.Reason, o.Detail, o.Package, o.Size, mtimeOf(o), o.Program, st.node, st.check, key)
	return err
}

// addedSeverity : un ajout prouvé sans danger reste signalé, en gravité basse : il dit ce qui
// est apparu sans alerter. Seules deux preuves comptent, qu'un intrus ne fabrique pas : le
// fichier est exactement celui que livre son paquet, ou l'élément ne donne par lui-même aucun
// accès (compte système sans shell, groupe sans droit, port local). Une reconnaissance par le
// contenu (sudoers de cloud-init, unité de k3s…) se forge : après validation, elle ne rabaisse
// rien.
func addedSeverity(o IntrusionObs) string {
	if o.Expected && (o.Package != "" || o.Inert) {
		return "basse"
	}
	return o.Severity
}

// upgraded : un fichier de la référence a changé, et son contenu est maintenant exactement celui
// que livre son paquet (mise à jour ordinaire). La référence le suit, sans signal ; un signal
// encore ouvert sur ce fichier se ferme (il n'est pas gardé).
func (st *stateCheck) upgraded(ctx context.Context, key string, o IntrusionObs) error {
	_, err := st.tx.ExecContext(ctx, `UPDATE intrusion_baselines SET fingerprint=?, title=?, size=?, mtime=?, reason=?, detail=?, package=?
		WHERE node=? AND check_id=? AND key=?`, o.Fingerprint, o.Title, o.Size, mtimeOf(o), o.Reason, o.Detail, o.Package, st.node, st.check, key)
	return err
}

// changedDescribe décrit le nouvel état ; si rien de lisible ne le distingue de l'ancien
// (même détail, même taille), il dit que le contenu a changé.
func changedDescribe(r baseRow, o IntrusionObs) string {
	after := obsDescribe(o)
	if after == r.describe() || after == "" {
		return cmp.Or(after+" · ", "") + "contenu différent de celui validé"
	}
	return after
}

// removed signale ce que la référence contient et que la machine n'a plus.
func (st *stateCheck) removed(ctx context.Context) error {
	for k, r := range st.rows {
		if _, ok := st.obs[k]; ok {
			continue
		}
		t := cmp.Or(r.title, k)
		if err := st.open(ctx, k, "removed", "moyenne", "Disparu : "+t, "Présent dans la référence, introuvable maintenant.", "", r.path,
			delta{r.describe(), absent, r.pkg, "", r.program}); err != nil {
			return err
		}
	}
	return nil
}

// IntrusionRunSeen dit si la machine a déjà un passage enregistré (ce n'est pas sa mise en route).
func (s *Store) IntrusionRunSeen(ctx context.Context, node string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM intrusion_runs WHERE node=?`, node).Scan(&n)
	return n > 0, err
}

// SaveIntrusionRun garde le dernier passage de la machine.
func (s *Store) SaveIntrusionRun(ctx context.Context, r IntrusionRun) error {
	un, _ := json.Marshal(nonNilMap(r.Unreadable))
	ua, _ := json.Marshal(nonNilMap(r.Unavailable))
	sk, _ := json.Marshal(nonNilSlice(r.Skipped))
	_, err := s.exec(ctx, `INSERT INTO intrusion_runs(node,started_at,finished_at,ok,incomplete,unreadable,unavailable,skipped,files,bytes,cpu_ms,message) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node) DO UPDATE SET started_at=excluded.started_at,finished_at=excluded.finished_at,ok=excluded.ok,incomplete=excluded.incomplete,
		unreadable=excluded.unreadable,unavailable=excluded.unavailable,skipped=excluded.skipped,files=excluded.files,bytes=excluded.bytes,cpu_ms=excluded.cpu_ms,message=excluded.message`,
		r.Node, ts(r.StartedAt), ts(r.FinishedAt), b2i(r.OK), b2i(r.Incomplete), string(un), string(ua), string(sk), r.Files, r.Bytes, r.CPUms, r.Message)
	return err
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Unverified : la machine ne peut pas être dite saine (jamais contrôlée, passage raté,
// incomplet, contrôle impossible ou trop ancien). L'inverse de Verified.
func (n IntrusionNode) Unverified(now time.Time) bool { return !n.Verified(now) }

// IntrusionNodes liste les machines contrôlées (ou en cours de référencement), par nom ; rien
// pour un accès limité à un dossier.
func (s *Store) IntrusionNodes(ctx context.Context, sc Scope) ([]IntrusionNode, error) {
	if sc.Limited { // le contrôle d'intrusion regarde les machines, pas un dossier
		return nil, nil
	}
	var names []string
	if err := eachRow(ctx, s.db, func(rs *sql.Rows) error {
		var n string
		if err := rs.Scan(&n); err != nil {
			return err
		}
		names = append(names, n)
		return nil
	}, `SELECT node FROM intrusion_runs UNION SELECT node FROM intrusion_checks ORDER BY node`); err != nil {
		return nil, err
	}
	out := make([]IntrusionNode, 0, len(names))
	for _, n := range names {
		node := IntrusionNode{Node: n}
		var checks, pendingChecks int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(validated_at=''),0) FROM intrusion_checks WHERE node=?`, n).Scan(&checks, &pendingChecks); err != nil {
			return nil, err
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM intrusion_baselines WHERE node=? AND validated_at='' AND gone=0`, n).Scan(&node.Pending); err != nil {
			return nil, err
		}
		node.Baseline = checks > 0
		node.Monitored = checks > 0 && pendingChecks == 0
		node.Validated = node.Monitored && node.Pending == 0
		var r IntrusionRun
		var st, fin, un, ua, sk string
		var ok, inc int
		err := s.db.QueryRowContext(ctx, `SELECT started_at,finished_at,ok,incomplete,unreadable,unavailable,skipped,files,bytes,cpu_ms,message FROM intrusion_runs WHERE node=?`, n).
			Scan(&st, &fin, &ok, &inc, &un, &ua, &sk, &r.Files, &r.Bytes, &r.CPUms, &r.Message)
		if err == nil {
			r.Node, r.StartedAt, r.FinishedAt, r.OK, r.Incomplete = n, parseTS(st), parseTS(fin), ok == 1, inc == 1
			_ = json.Unmarshal([]byte(un), &r.Unreadable)
			_ = json.Unmarshal([]byte(ua), &r.Unavailable)
			_ = json.Unmarshal([]byte(sk), &r.Skipped)
			node.LastRun = &r
		} else if err != sql.ErrNoRows {
			return nil, err
		}
		out = append(out, node)
	}
	return s.withUncontrolled(ctx, out)
}

// IntrusionSignals liste les signaux, les plus graves d'abord. node vide : toutes les machines.
// Rien pour un accès limité à un dossier.
func (s *Store) IntrusionSignals(ctx context.Context, sc Scope, node string, includeClosed bool) ([]IntrusionSignal, error) {
	if sc.Limited {
		return nil, nil
	}
	q := `SELECT id,node,check_id,key,change,severity,title,detail,status,status_note,first_seen,last_seen,closed_at,before,after,package,path,program,accepted_at,decided_by,fp FROM intrusion_signals WHERE 1=1`
	var args []any
	if node != "" {
		q += ` AND node=?`
		args = append(args, node)
	}
	if !includeClosed {
		q += ` AND closed_at=''`
	}
	q += ` ORDER BY CASE severity WHEN 'critique' THEN 0 WHEN 'haute' THEN 1 WHEN 'moyenne' THEN 2 ELSE 3 END, first_seen DESC, id DESC`
	rs, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []IntrusionSignal
	for rs.Next() {
		var g IntrusionSignal
		var first, last, closed, accepted, by string
		if err := rs.Scan(&g.ID, &g.Node, &g.Check, &g.Key, &g.Change, &g.Severity, &g.Title, &g.Detail, &g.Status, &g.StatusNote, &first, &last, &closed,
			&g.Before, &g.After, &g.Package, &g.Path, &g.Program, &accepted, &by, &g.fp); err != nil {
			return nil, err
		}
		g.FirstSeen, g.LastSeen, g.Closed = parseTS(first), parseTS(last), closed != ""
		g.AcceptedAt, g.DecidedBy = parseTS(accepted), by
		out = append(out, g)
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	return out, s.markSame(ctx, out)
}

// PendingBaseline liste ce qui attend la validation de l'utilisateur.
func (s *Store) PendingBaseline(ctx context.Context, node string) ([]BaselineEntry, error) {
	return pendingEntries(ctx, s.db, node)
}

// pendingQuery : la liste en attente d'une machine, telle que PendingBaseline la rend.
const pendingQuery = `SELECT check_id,key,title,fingerprint,path,expected,reason,package,program FROM intrusion_baselines WHERE node=? AND validated_at='' AND gone=0 ORDER BY check_id,key`

func pendingEntries(ctx context.Context, q querier, node string) ([]BaselineEntry, error) {
	var out []BaselineEntry
	err := eachRow(ctx, q, func(rs *sql.Rows) error {
		var e BaselineEntry
		if err := rs.Scan(&e.Check, &e.Key, &e.Title, &e.Fingerprint, &e.Path, &e.Expected, &e.Reason, &e.Package, &e.Program); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	}, pendingQuery, node)
	return out, err
}

// SplitPending sépare une liste en attente : ce qui mérite un regard, du plus important au
// moins important (reviewRank), puis ce qui est démontrablement d'origine, dans l'ordre reçu.
func SplitPending(entries []BaselineEntry) (review, expected []BaselineEntry) {
	for _, e := range entries {
		if e.Expected {
			expected = append(expected, e)
		} else {
			review = append(review, e)
		}
	}
	slices.SortStableFunc(review, func(a, b BaselineEntry) int {
		return cmp.Or(cmp.Compare(reviewRank(a), reviewRank(b)), comparePorts(a, b))
	})
	return review, expected
}

// checkPorts : le contrôle des ports en écoute.
const checkPorts = "ports"

// comparePorts range les ports par protocole et numéro : IPv4 et IPv6 d'un même port se
// suivent, et se relisent d'une ligne.
func comparePorts(a, b BaselineEntry) int {
	if a.Check != checkPorts || b.Check != checkPorts {
		return 0
	}
	num := func(k string) (string, int) {
		proto, _, _ := strings.Cut(k, ":")
		n, _ := strconv.Atoi(k[strings.LastIndex(k, ":")+1:])
		return proto, n
	}
	pa, na := num(a.Key)
	pb, nb := num(b.Key)
	return cmp.Or(cmp.Compare(pa, pb), cmp.Compare(na, nb))
}

// reviewRank range ce qui est à relire : comptes (root d'abord), droits d'administration, clés
// et sudoers, connexions, ports, fichiers, et enfin les autres appartenances à un groupe.
func reviewRank(e BaselineEntry) int {
	switch {
	case e.Key == "user:root":
		return 0
	case strings.HasPrefix(e.Key, "user:"):
		return 1
	case strings.HasPrefix(e.Key, "group:") && strings.HasPrefix(e.Reason, "droits d'administration"):
		return 2
	case e.Check == "cles-ssh" || e.Check == "sudoers":
		return 3
	case e.Check == "connexions-ssh":
		return 4
	case e.Check == checkPorts:
		return 5
	case strings.HasPrefix(e.Key, "group:"):
		return 7
	}
	return 6
}

// IntrusionClassify dit si le prochain passage sur la machine doit classer ce qu'il voit
// (attendu ou à regarder) : tant qu'elle n'a pas de référence, ou qu'une part attend d'être
// validée (un contrôle, ou des éléments qu'un périmètre élargi a mis à relire). Un contrôle qui
// n'a jamais tourné (indisponible ici) n'y compte pas.
func (s *Store) IntrusionClassify(ctx context.Context, node string) (bool, error) {
	var checks, pending, rows int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(validated_at=''),0), (SELECT COUNT(*) FROM intrusion_baselines WHERE node=?1 AND validated_at='' AND gone=0)
		FROM intrusion_checks WHERE node=?1`, node).Scan(&checks, &pending, &rows)
	return checks == 0 || pending > 0 || rows > 0, err
}

// ErrStale : la liste en attente n'est plus celle que l'utilisateur a vue.
var ErrStale = errors.New("la référence a changé depuis son affichage : relisez-la")

// PendingDigest résume une liste en attente. L'utilisateur valide ce qu'il a vu : le client
// renvoie l'empreinte de la liste affichée, et la validation est refusée si elle a changé.
// L'empreinte ne dépend ni de l'ordre d'affichage ni du classement (attendu ou à regarder) :
// seulement des éléments eux-mêmes.
func PendingDigest(entries []BaselineEntry) string {
	entries = slices.Clone(entries)
	slices.SortFunc(entries, func(a, b BaselineEntry) int {
		return cmp.Or(cmp.Compare(a.Check, b.Check), cmp.Compare(a.Key, b.Key))
	})
	h := sha256.New()
	for _, e := range entries {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\n", e.Check, e.Key, e.Fingerprint, e.Path)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// ValidateIntrusionBaseline valide la référence en attente de la machine, si elle est toujours
// celle dont digest est l'empreinte (PendingDigest de la liste affichée).
func (s *Store) ValidateIntrusionBaseline(ctx context.Context, node, digest string, now time.Time) error {
	return s.ValidateIntrusionBaselines(ctx, []NodeDigest{{Node: node, Digest: digest}}, now)
}

// NodeDigest : une machine et l'empreinte de la liste en attente que l'utilisateur a relue.
// Keys, si elle n'est pas vide, restreint la validation à un lot (PendingLots) : exactement
// ses clés, Digest étant alors l'empreinte du lot (PendingLot.Digest). Plusieurs lots d'une
// machine se valident par une entrée chacun.
//
// Only ou Except (une sélection dans la liste entière, Digest étant alors son PendingDigest) :
// exactement ces éléments, ou tous sauf ceux-là (par leur clé). Ce qui n'est pas validé
// attend, et signale s'il change, comme pour les lots. Une clé absente de la liste, ou une
// sélection vide, est refusée (ErrInvalid) : la liste n'a pas bougé, la demande est fausse.
// Nil veut dire « absent » ; une liste vide non nulle (« [] » reçu) est refusée, jamais lue
// comme « toute la liste ».
type NodeDigest struct {
	Node, Digest string
	Keys         []string
	Only, Except []string
}

// ValidateIntrusionBaselines valide plusieurs références d'un coup (la relecture du parc) :
// toutes ou aucune. Si une liste a changé depuis son affichage, rien n'est validé et l'erreur
// (ErrStale) nomme la machine. Une même machine peut venir plusieurs fois, un lot par entrée.
func (s *Store) ValidateIntrusionBaselines(ctx context.Context, nodes []NodeDigest, now time.Time) error {
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, nd := range nodes {
		if err := validateBaselineTx(ctx, tx, nd, len(nodes) > 1, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// pick rend les éléments à valider de la liste en attente pend, et si c'est la liste entière.
func (nd NodeDigest) pick(pend []BaselineEntry) ([]BaselineEntry, bool, error) {
	// Un champ présent mais vide (non nil) est une sélection fausse, jamais « toute la liste ».
	selection := nd.Only != nil || nd.Except != nil
	switch {
	case selection && (nd.Keys != nil || nd.Only != nil && nd.Except != nil):
		return nil, false, fmt.Errorf("%w : keys (un lot), only et except s'excluent", ErrInvalid)
	case nd.Keys != nil && len(nd.Keys) == 0:
		return nil, false, fmt.Errorf("%w : lot vide", ErrInvalid)
	case selection && nd.Digest != PendingDigest(pend):
		return nil, false, ErrStale
	case selection:
		sub, err := pickKeys(pend, nd.Only, nd.Except)
		return sub, false, err
	case nd.Keys != nil:
		sub, err := pickLot(pend, nd.Keys, nd.Digest)
		return sub, false, err
	case nd.Digest != PendingDigest(pend):
		return nil, false, ErrStale
	}
	return pend, true, nil
}

// validateBaselineTx valide la référence en attente d'une machine si sa liste est bien celle
// que l'utilisateur a relue ; named : l'erreur nomme la machine.
func validateBaselineTx(ctx context.Context, tx *sql.Tx, nd NodeDigest, named bool, now time.Time) error {
	pend, err := pendingEntries(ctx, tx, nd.Node)
	if err != nil {
		return err
	}
	stale := func(err error) error {
		if named {
			return fmt.Errorf("%s : %w", nd.Node, err)
		}
		return err
	}
	sub, whole, err := nd.pick(pend)
	if err != nil {
		return stale(err)
	}
	if err := markValidated(ctx, tx, nd.Node, sub, whole, now); err != nil {
		return err
	}
	// Chaque contrôle passe sous surveillance, même validé en partie : ce qui n'est pas validé
	// garde sa référence provisoire (l'état vu au dernier passage) et signale s'il change, comme
	// les éléments qu'un périmètre élargi met à relire (voir compare).
	_, err = tx.ExecContext(ctx, `UPDATE intrusion_checks SET validated_at=? WHERE node=? AND validated_at=''`, ts(now), nd.Node)
	return err
}

// markValidated valide les éléments relus : toute la liste (whole), sinon ceux de sub (lots,
// sélection).
func markValidated(ctx context.Context, tx *sql.Tx, node string, sub []BaselineEntry, whole bool, now time.Time) error {
	if whole {
		_, err := tx.ExecContext(ctx, `UPDATE intrusion_baselines SET validated_at=? WHERE node=? AND validated_at='' AND gone=0`, ts(now), node)
		return err
	}
	for _, e := range sub {
		if _, err := tx.ExecContext(ctx, `UPDATE intrusion_baselines SET validated_at=? WHERE node=? AND check_id=? AND key=? AND validated_at='' AND gone=0`,
			ts(now), node, e.Check, e.Key); err != nil {
			return err
		}
	}
	return nil
}

// ChangeRule : le genre d'un signal de règle absolue (les écarts sont added, modified, removed).
const ChangeRule = "rule"

// triagedSignal : ce qu'il faut d'un écart accepté pour l'intégrer à la référence.
type triagedSignal struct {
	id                                                                                int64
	node, check, key, change, severity, fp, path, title, detail, reason, pkg, program string
	acceptedAt                                                                        string // règle déjà écartée : quand
}

// intoBaseline intègre l'écart accepté à la référence : un retrait l'en ôte ; un ajout ou une
// modification y entre avec son état, lisible pour un prochain écart.
func (g triagedSignal) intoBaseline(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if g.change == "removed" {
		_, err := tx.ExecContext(ctx, `DELETE FROM intrusion_baselines WHERE node=? AND check_id=? AND key=?`, g.node, g.check, g.key)
		return err
	}
	title := strings.TrimPrefix(strings.TrimPrefix(g.title, "Nouveau : "), "Modifié : ")
	_, err := tx.ExecContext(ctx, `INSERT INTO intrusion_baselines(node,check_id,key,fingerprint,title,path,first_seen,validated_at,detail,reason,package,program) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node,check_id,key) DO UPDATE SET fingerprint=excluded.fingerprint,title=excluded.title,path=excluded.path,size=0,mtime='',
		validated_at=excluded.validated_at,detail=excluded.detail,reason=excluded.reason,package=excluded.package,program=excluded.program`,
		g.node, g.check, g.key, g.fp, title, g.path, ts(now), ts(now), g.detail, g.reason, g.pkg, g.program)
	return err
}

// IntrusionFileCache donne, pour chaque fichier validé de la référence, ce qui permet de ne
// pas le relire s'il n'a pas changé (clé : chemin).
func (s *Store) IntrusionFileCache(ctx context.Context, node string) (map[string]FileStamp, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT path,fingerprint,size,mtime FROM intrusion_baselines WHERE node=? AND validated_at!='' AND path!=''`, node)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]FileStamp{}
	for rs.Next() {
		var p, fp, mt string
		var size int64
		if err := rs.Scan(&p, &fp, &size, &mt); err != nil {
			return nil, err
		}
		out[p] = FileStamp{Fingerprint: fp, Size: size, ModTime: parseTS(mt)}
	}
	return out, rs.Err()
}

// IntrusionStamp change dès qu'un passage se termine ou qu'un signal apparaît, change ou se
// clôt : la page Intrusions s'en sert pour se relire seule, sans tout recalculer.
func (s *Store) IntrusionStamp(ctx context.Context) (string, error) {
	var last, seen string
	var runs, open int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT max(finished_at) FROM intrusion_runs),''), (SELECT count(*) FROM intrusion_runs),
		COALESCE((SELECT max(last_seen) FROM intrusion_signals),''), (SELECT count(*) FROM intrusion_signals WHERE closed_at='')`).Scan(&last, &runs, &seen, &open)
	return fmt.Sprintf("%s/%d/%s/%d", last, runs, seen, open), err
}
