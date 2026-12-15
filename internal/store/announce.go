package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// Pré-annonces : entrées des flux de veille (RSS, Atom), rapprochées de l'inventaire par
// le nom des paquets et des images qu'elles citent. Une annonce qui cite un paquet
// installé est signalée avant qu'OSV ne publie les versions touchées.
const announceSchema = `
CREATE TABLE IF NOT EXISTS announcements (
	id TEXT PRIMARY KEY,         -- flux + identifiant de l'entrée
	feed TEXT NOT NULL,
	title TEXT NOT NULL,
	link TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	published TEXT NOT NULL DEFAULT '',
	seen_at TEXT NOT NULL,
	matches TEXT NOT NULL DEFAULT '', -- noms de l'inventaire cités, séparés par des espaces
	notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS announcements_seen ON announcements(seen_at);
`

// Announcement est une pré-annonce.
type Announcement struct {
	ID, Feed, Title, Link, Summary string
	Published, SeenAt              time.Time
	Matches                        []string
}

// When renvoie la date de publication, ou à défaut celle de la découverte.
func (a Announcement) When() time.Time {
	if !a.Published.IsZero() {
		return a.Published
	}
	return a.SeenAt
}

// InventoryNames renvoie, en minuscules, les noms des paquets et des images présents.
func (s *Store) InventoryNames(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.each(ctx, `SELECT DISTINCT lower(p.name) FROM packages p WHERE p.source IN (SELECT source FROM targets WHERE present = 1)`, func(r *sql.Rows) error {
		var n string
		if err := r.Scan(&n); err != nil {
			return err
		}
		out[n] = true
		if i := strings.LastIndexAny(n, "/:"); i >= 0 && i+1 < len(n) { // github.com/x/y, org.apache:commons
			out[n[i+1:]] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = s.each(ctx, `SELECT DISTINCT lower(image) FROM targets WHERE present = 1 AND image <> ''`, func(r *sql.Rows) error {
		var img string
		if err := r.Scan(&img); err != nil {
			return err
		}
		img, _, _ = strings.Cut(img, "@")
		if i := strings.LastIndex(img, ":"); i > strings.LastIndex(img, "/") {
			img = img[:i]
		}
		if i := strings.LastIndex(img, "/"); i >= 0 {
			img = img[i+1:]
		}
		if img != "" {
			out[img] = true
		}
		return nil
	})
	return out, err
}

// SaveAnnouncements enregistre les nouvelles entrées d'un flux et renvoie leur nombre.
// Les entrées déjà connues ne sont pas modifiées. À la première lecture d'un flux, ses
// entrées sont notées comme déjà signalées : l'historique ne déclenche pas d'alertes.
func (s *Store) SaveAnnouncements(ctx context.Context, feed string, items []Announcement) (int, error) {
	n := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var known int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM announcements WHERE feed = ?`, feed).Scan(&known); err != nil {
			return err
		}
		quiet := known == 0
		for _, a := range items {
			res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO announcements(id, feed, title, link, summary, published, seen_at, matches, notified)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, feed+" "+a.ID, feed, a.Title, a.Link, a.Summary, fmtTime(a.Published), now(), strings.Join(a.Matches, " "), quiet)
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k > 0 {
				n++
			}
		}
		// On garde un an de veille.
		_, err := tx.ExecContext(ctx, `DELETE FROM announcements WHERE seen_at < ?`, fmtTime(time.Now().AddDate(-1, 0, 0)))
		return err
	})
	return n, err
}

// Announcements liste les pré-annonces, les plus récentes d'abord ; matched : seulement
// celles qui citent l'inventaire.
func (s *Store) Announcements(ctx context.Context, matched bool, limit int) ([]Announcement, error) {
	q := `SELECT id, feed, title, link, summary, published, seen_at, matches FROM announcements`
	if matched {
		q += ` WHERE matches <> ''`
	}
	q += ` ORDER BY COALESCE(NULLIF(published, ''), seen_at) DESC LIMIT ?`
	var out []Announcement
	err := s.each(ctx, q, func(r *sql.Rows) error {
		var a Announcement
		var pub, seen, m string
		if err := r.Scan(&a.ID, &a.Feed, &a.Title, &a.Link, &a.Summary, &pub, &seen, &m); err != nil {
			return err
		}
		a.Published, a.SeenAt, a.Matches = ParseTime(pub), ParseTime(seen), strings.Fields(m)
		out = append(out, a)
		return nil
	}, limit)
	return out, err
}

// UnnotifiedAnnouncements liste les pré-annonces qui citent l'inventaire et n'ont pas
// encore été signalées.
func (s *Store) UnnotifiedAnnouncements(ctx context.Context) ([]Announcement, error) {
	var out []Announcement
	err := s.each(ctx, `SELECT id, feed, title, link, summary, matches FROM announcements WHERE matches <> '' AND notified = 0 ORDER BY seen_at LIMIT 20`, func(r *sql.Rows) error {
		var a Announcement
		var m string
		if err := r.Scan(&a.ID, &a.Feed, &a.Title, &a.Link, &a.Summary, &m); err != nil {
			return err
		}
		a.Matches = strings.Fields(m)
		out = append(out, a)
		return nil
	})
	return out, err
}

// MarkAnnouncementsNotified note des pré-annonces comme signalées.
func (s *Store) MarkAnnouncementsNotified(ctx context.Context, ids []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE announcements SET notified = 1 WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// FeedOK note une actualisation réussie d'une source.
func (s *Store) FeedOK(ctx context.Context, name string, count int) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return setFeed(ctx, tx, name, "", count) })
}
