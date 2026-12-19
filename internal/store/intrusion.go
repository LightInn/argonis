package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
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
	UNIQUE (node, check_id, key, change)
);
CREATE TABLE IF NOT EXISTS intrusion_runs (
	node TEXT PRIMARY KEY,
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL,
	ok INTEGER NOT NULL,
	incomplete INTEGER NOT NULL DEFAULT 0,
	unreadable TEXT NOT NULL DEFAULT '{}',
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
}

// IntrusionSignal est un écart à la référence ou une règle absolue enfreinte.
// Change : rule, added, modified ou removed.
type IntrusionSignal struct {
	ID                                        int64
	Node, Check, Key, Change, Severity, Title string
	Detail, Status, StatusNote                string
	FirstSeen, LastSeen                       time.Time
	Closed                                    bool
}

// IntrusionRun est le dernier passage d'une machine et ce qu'il a coûté.
type IntrusionRun struct {
	Node                  string
	StartedAt, FinishedAt time.Time
	OK, Incomplete        bool
	Unreadable            map[string]string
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
	Pending   int  // éléments en attente de validation
}

// BaselineEntry est un élément de la référence.
type BaselineEntry struct {
	Check, Key, Title, Fingerprint, Path string
	Validated                            bool
}

// FileStamp : ce qu'on retient d'un fichier suivi pour ne pas le relire s'il n'a pas bougé.
type FileStamp struct {
	Fingerprint string
	Size        int64
	ModTime     time.Time
}

var intrusionStatuses = map[string]bool{"open": true, "in_progress": true, "accepted": true, "false_positive": true}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func parseTS(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// RecordIntrusion enregistre le résultat d'un passage. ran : contrôles terminés (valeur : la
// disparition d'une clé est-elle un changement ?). Un contrôle absent de ran n'ouvre ni ne ferme rien.
// Renvoie les signaux apparus (ou réapparus) à ce passage.
func (s *Store) RecordIntrusion(ctx context.Context, node string, ran map[string]bool, obs []IntrusionObs, now time.Time) ([]IntrusionSignal, error) {
	tx, err := s.db.BeginTx(ctx, nil)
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
			if o.Kind == "rule" {
				rules = append(rules, o)
			} else {
				states = append(states, o)
			}
		}
		f1, err := recordRules(ctx, tx, node, id, rules, ts(now))
		if err != nil {
			return nil, err
		}
		f2, err := recordStates(ctx, tx, node, id, ran[id], states, ts(now))
		if err != nil {
			return nil, err
		}
		fresh = append(fresh, f1...)
		fresh = append(fresh, f2...)
	}
	return fresh, tx.Commit()
}

// upsertSignal ouvre le signal, le rouvre s'il était clos, ou le rafraîchit. fresh : nouveau ou rouvert.
func upsertSignal(ctx context.Context, tx *sql.Tx, node, check, key, change string, sev, title, detail, fp, path, now string) (IntrusionSignal, bool, error) {
	sig := IntrusionSignal{
		Node: node, Check: check, Key: key, Change: change, Severity: sev, Title: title, Detail: detail, Status: "open",
		FirstSeen: parseTS(now), LastSeen: parseTS(now),
	}
	var id int64
	var closed string
	err := tx.QueryRowContext(ctx, `SELECT id, closed_at FROM intrusion_signals WHERE node=? AND check_id=? AND key=? AND change=?`,
		node, check, key, change).Scan(&id, &closed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.ExecContext(ctx, `INSERT INTO intrusion_signals(node,check_id,key,change,severity,title,detail,fp,path,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			node, check, key, change, sev, title, detail, fp, path, now, now)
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
		_, err = tx.ExecContext(ctx, `UPDATE intrusion_signals SET severity=?,title=?,detail=?,fp=?,path=?,status='open',status_note='',first_seen=?,last_seen=?,closed_at='' WHERE id=?`,
			sev, title, detail, fp, path, now, now, id)
		return sig, true, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE intrusion_signals SET severity=?,title=?,detail=?,fp=?,path=?,last_seen=? WHERE id=?`, sev, title, detail, fp, path, now, id)
	return sig, false, err
}

// closeStale ferme les signaux ouverts de ce contrôle (changements donnés) qui ne sont plus d'actualité.
func closeStale(ctx context.Context, tx *sql.Tx, node, check string, rule bool, keep map[string]bool, now string) error {
	q := `SELECT id, key, change FROM intrusion_signals WHERE node=? AND check_id=? AND closed_at='' AND change`
	if rule {
		q += `='rule'`
	} else {
		q += `!='rule'`
	}
	rows, err := tx.QueryContext(ctx, q, node, check)
	if err != nil {
		return err
	}
	var stale []int64
	for rows.Next() {
		var id int64
		var key, change string
		if err := rows.Scan(&id, &key, &change); err != nil {
			rows.Close()
			return err
		}
		if !keep[key+"\x00"+change] {
			stale = append(stale, id)
		}
	}
	rows.Close()
	for _, id := range stale {
		if _, err := tx.ExecContext(ctx, `UPDATE intrusion_signals SET closed_at=? WHERE id=?`, now, id); err != nil {
			return err
		}
	}
	return nil
}

func recordRules(ctx context.Context, tx *sql.Tx, node, check string, rules []IntrusionObs, now string) ([]IntrusionSignal, error) {
	var fresh []IntrusionSignal
	keep := map[string]bool{}
	for _, o := range rules {
		keep[o.Key+"\x00rule"] = true
		sig, isNew, err := upsertSignal(ctx, tx, node, check, o.Key, "rule", o.Severity, o.Title, o.Detail, "", o.Path, now)
		if err != nil {
			return nil, err
		}
		if isNew {
			fresh = append(fresh, sig)
		}
	}
	return fresh, closeStale(ctx, tx, node, check, true, keep, now)
}

type baseRow struct{ fp, title string }

func recordStates(ctx context.Context, tx *sql.Tx, node, check string, removal bool, states []IntrusionObs, now string) ([]IntrusionSignal, error) {
	// Mode : référence à construire (en attente) ou à comparer (validée).
	var validatedAt string
	err := tx.QueryRowContext(ctx, `SELECT validated_at FROM intrusion_checks WHERE node=? AND check_id=?`, node, check).Scan(&validatedAt)
	pending := false
	switch {
	case errors.Is(err, sql.ErrNoRows):
		pending = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO intrusion_checks(node,check_id,seeded_at) VALUES(?,?,?)`, node, check, now); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		pending = validatedAt == ""
	}
	rows := map[string]baseRow{}
	rs, err := tx.QueryContext(ctx, `SELECT key, fingerprint, title FROM intrusion_baselines WHERE node=? AND check_id=?`, node, check)
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var k string
		var r baseRow
		if err := rs.Scan(&k, &r.fp, &r.title); err != nil {
			rs.Close()
			return nil, err
		}
		rows[k] = r
	}
	rs.Close()
	obs := map[string]IntrusionObs{}
	for _, o := range states {
		obs[o.Key] = o
	}
	mtime := func(o IntrusionObs) string {
		if o.ModTime.IsZero() {
			return ""
		}
		return ts(o.ModTime)
	}

	if pending {
		for k, o := range obs {
			_, err := tx.ExecContext(ctx, `INSERT INTO intrusion_baselines(node,check_id,key,fingerprint,title,path,size,mtime,first_seen) VALUES(?,?,?,?,?,?,?,?,?)
				ON CONFLICT(node,check_id,key) DO UPDATE SET fingerprint=excluded.fingerprint,title=excluded.title,path=excluded.path,size=excluded.size,mtime=excluded.mtime`,
				node, check, k, o.Fingerprint, o.Title, o.Path, o.Size, mtime(o), now)
			if err != nil {
				return nil, err
			}
		}
		for k := range rows {
			if _, ok := obs[k]; !ok {
				if _, err := tx.ExecContext(ctx, `DELETE FROM intrusion_baselines WHERE node=? AND check_id=? AND key=? AND validated_at=''`, node, check, k); err != nil {
					return nil, err
				}
			}
		}
		return nil, nil
	}

	var fresh []IntrusionSignal
	keep := map[string]bool{}
	open := func(key, change, sev, title, detail, fp, path string) error {
		keep[key+"\x00"+change] = true
		sig, isNew, err := upsertSignal(ctx, tx, node, check, key, change, sev, title, detail, fp, path, now)
		if isNew {
			fresh = append(fresh, sig)
		}
		return err
	}
	for k, o := range obs {
		r, ok := rows[k]
		switch {
		case !ok:
			if err := open(k, "added", o.Severity, "Nouveau : "+o.Title, o.Detail, o.Fingerprint, o.Path); err != nil {
				return nil, err
			}
		case r.fp != o.Fingerprint:
			if err := open(k, "modified", o.Severity, "Modifié : "+o.Title, o.Detail, o.Fingerprint, o.Path); err != nil {
				return nil, err
			}
		default: // identique : on rafraîchit la taille et la date pour ne pas relire le fichier
			if o.Path != "" {
				if _, err := tx.ExecContext(ctx, `UPDATE intrusion_baselines SET size=?, mtime=? WHERE node=? AND check_id=? AND key=?`, o.Size, mtime(o), node, check, k); err != nil {
					return nil, err
				}
			}
		}
	}
	if removal {
		for k, r := range rows {
			if _, ok := obs[k]; ok {
				continue
			}
			t := r.title
			if t == "" {
				t = k
			}
			if err := open(k, "removed", "moyenne", "Disparu : "+t, "Présent dans la référence, introuvable maintenant.", "", ""); err != nil {
				return nil, err
			}
		}
	}
	return fresh, closeStale(ctx, tx, node, check, false, keep, now)
}

// SaveIntrusionRun garde le dernier passage de la machine.
func (s *Store) SaveIntrusionRun(ctx context.Context, r IntrusionRun) error {
	un, _ := json.Marshal(nonNilMap(r.Unreadable))
	sk, _ := json.Marshal(nonNilSlice(r.Skipped))
	_, err := s.db.ExecContext(ctx, `INSERT INTO intrusion_runs(node,started_at,finished_at,ok,incomplete,unreadable,skipped,files,bytes,cpu_ms,message) VALUES(?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(node) DO UPDATE SET started_at=excluded.started_at,finished_at=excluded.finished_at,ok=excluded.ok,incomplete=excluded.incomplete,
		unreadable=excluded.unreadable,skipped=excluded.skipped,files=excluded.files,bytes=excluded.bytes,cpu_ms=excluded.cpu_ms,message=excluded.message`,
		r.Node, ts(r.StartedAt), ts(r.FinishedAt), b2i(r.OK), b2i(r.Incomplete), string(un), string(sk), r.Files, r.Bytes, r.CPUms, r.Message)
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

// IntrusionNodes liste les machines contrôlées (ou en cours de référencement), par nom.
func (s *Store) IntrusionNodes(ctx context.Context) ([]IntrusionNode, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT node FROM intrusion_runs UNION SELECT node FROM intrusion_checks ORDER BY node`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rs.Next() {
		var n string
		if err := rs.Scan(&n); err != nil {
			rs.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rs.Close()
	out := make([]IntrusionNode, 0, len(names))
	for _, n := range names {
		node := IntrusionNode{Node: n}
		var checks, pendingChecks int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(validated_at=''),0) FROM intrusion_checks WHERE node=?`, n).Scan(&checks, &pendingChecks); err != nil {
			return nil, err
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM intrusion_baselines WHERE node=? AND validated_at=''`, n).Scan(&node.Pending); err != nil {
			return nil, err
		}
		node.Baseline = checks > 0
		node.Validated = checks > 0 && pendingChecks == 0 && node.Pending == 0
		var r IntrusionRun
		var st, fin, un, sk string
		var ok, inc int
		err := s.db.QueryRowContext(ctx, `SELECT started_at,finished_at,ok,incomplete,unreadable,skipped,files,bytes,cpu_ms,message FROM intrusion_runs WHERE node=?`, n).
			Scan(&st, &fin, &ok, &inc, &un, &sk, &r.Files, &r.Bytes, &r.CPUms, &r.Message)
		if err == nil {
			r.Node, r.StartedAt, r.FinishedAt, r.OK, r.Incomplete = n, parseTS(st), parseTS(fin), ok == 1, inc == 1
			_ = json.Unmarshal([]byte(un), &r.Unreadable)
			_ = json.Unmarshal([]byte(sk), &r.Skipped)
			node.LastRun = &r
		} else if err != sql.ErrNoRows {
			return nil, err
		}
		out = append(out, node)
	}
	return out, nil
}

// IntrusionSignals liste les signaux, les plus graves d'abord. node vide : toutes les machines.
func (s *Store) IntrusionSignals(ctx context.Context, node string, includeClosed bool) ([]IntrusionSignal, error) {
	q := `SELECT id,node,check_id,key,change,severity,title,detail,status,status_note,first_seen,last_seen,closed_at FROM intrusion_signals WHERE 1=1`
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
		var first, last, closed string
		if err := rs.Scan(&g.ID, &g.Node, &g.Check, &g.Key, &g.Change, &g.Severity, &g.Title, &g.Detail, &g.Status, &g.StatusNote, &first, &last, &closed); err != nil {
			return nil, err
		}
		g.FirstSeen, g.LastSeen, g.Closed = parseTS(first), parseTS(last), closed != ""
		out = append(out, g)
	}
	return out, rs.Err()
}

// PendingBaseline liste ce qui attend la validation de l'utilisateur.
func (s *Store) PendingBaseline(ctx context.Context, node string) ([]BaselineEntry, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT check_id,key,title,fingerprint,path FROM intrusion_baselines WHERE node=? AND validated_at='' ORDER BY check_id,key`, node)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []BaselineEntry
	for rs.Next() {
		var e BaselineEntry
		if err := rs.Scan(&e.Check, &e.Key, &e.Title, &e.Fingerprint, &e.Path); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rs.Err()
}

// ErrStale : la liste en attente n'est plus celle que l'utilisateur a vue.
var ErrStale = errors.New("la référence a changé depuis son affichage : relisez-la")

// PendingDigest résume une liste en attente. L'utilisateur valide ce qu'il a vu : le client
// renvoie l'empreinte de la liste affichée, et la validation est refusée si elle a changé.
func PendingDigest(entries []BaselineEntry) string {
	h := sha256.New()
	for _, e := range entries {
		_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\n", e.Check, e.Key, e.Fingerprint, e.Path)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// ValidateIntrusionBaseline valide la référence en attente de la machine, si elle est toujours
// celle dont digest est l'empreinte (PendingDigest de la liste affichée).
func (s *Store) ValidateIntrusionBaseline(ctx context.Context, node, digest string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rs, err := tx.QueryContext(ctx, `SELECT check_id,key,title,fingerprint,path FROM intrusion_baselines WHERE node=? AND validated_at='' ORDER BY check_id,key`, node)
	if err != nil {
		return err
	}
	var pend []BaselineEntry
	for rs.Next() {
		var e BaselineEntry
		if err := rs.Scan(&e.Check, &e.Key, &e.Title, &e.Fingerprint, &e.Path); err != nil {
			rs.Close()
			return err
		}
		pend = append(pend, e)
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return err
	}
	if digest != PendingDigest(pend) {
		return ErrStale
	}
	for _, q := range []string{
		`UPDATE intrusion_baselines SET validated_at=? WHERE node=? AND validated_at=''`,
		`UPDATE intrusion_checks SET validated_at=? WHERE node=? AND validated_at=''`,
	} {
		if _, err := tx.ExecContext(ctx, q, ts(now), node); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// TriageIntrusion enregistre la décision de l'utilisateur sur un signal. « accepted » sur un
// signal d'état l'intègre à la référence et le clôt.
func (s *Store) TriageIntrusion(ctx context.Context, id int64, status, note string, now time.Time) error {
	if !intrusionStatuses[status] {
		return fmt.Errorf("%w : statut %q", ErrInvalid, status)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var node, check, key, change, fp, path string
	err = tx.QueryRowContext(ctx, `SELECT node,check_id,key,change,fp,path FROM intrusion_signals WHERE id=?`, id).Scan(&node, &check, &key, &change, &fp, &path)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w : signal %d introuvable", ErrInvalid, id)
	}
	if err != nil {
		return err
	}
	if status == "accepted" && change != "rule" {
		switch change {
		case "removed":
			_, err = tx.ExecContext(ctx, `DELETE FROM intrusion_baselines WHERE node=? AND check_id=? AND key=?`, node, check, key)
		default:
			_, err = tx.ExecContext(ctx, `INSERT INTO intrusion_baselines(node,check_id,key,fingerprint,title,path,first_seen,validated_at) VALUES(?,?,?,?,?,?,?,?)
				ON CONFLICT(node,check_id,key) DO UPDATE SET fingerprint=excluded.fingerprint,path=excluded.path,size=0,mtime='',validated_at=excluded.validated_at`,
				node, check, key, fp, key, path, ts(now), ts(now))
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE intrusion_signals SET closed_at=? WHERE id=?`, ts(now), id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE intrusion_signals SET status=?, status_note=? WHERE id=?`, status, note, id); err != nil {
		return err
	}
	return tx.Commit()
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
