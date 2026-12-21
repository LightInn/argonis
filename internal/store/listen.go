package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Relevé d'écoute de l'hôte (voir services.ListenSources) : les paquets sources dont un
// programme écoute sur le réseau, et si ce relevé est complet. Complet, il permet à la
// pertinence de dire qu'un paquet à démon (openssh, samba…) n'écoute pas ici ; sans ligne ou
// incomplet, on n'en sait rien et ces paquets restent à examiner.
const listenSchema = `
CREATE TABLE IF NOT EXISTS host_listen (
	target_id TEXT PRIMARY KEY,
	complete INTEGER NOT NULL DEFAULT 0,
	sources TEXT NOT NULL DEFAULT ''
);
`

// hostListen : le relevé d'écoute d'une cible, et ses interfaces d'administration ouvertes
// (colonne admin, une par ligne : « docker-api 0.0.0.0:2375 »).
type hostListen struct {
	complete bool
	sources  []string
	admin    []report.AdminListen
}

// ReplaceHostListen enregistre le relevé d'écoute d'un hôte ; nil (secondaire plus ancien,
// /proc illisible) l'efface : l'écoute redevient inconnue. Une réécriture à l'identique ne
// change rien (les déclencheurs de data_gen ne comptent que les vraies modifications).
func (s *Store) ReplaceHostListen(ctx context.Context, targetID string, l *report.Listen) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_listen WHERE target_id NOT IN (SELECT id FROM targets)`); err != nil {
			return err
		}
		if l == nil {
			_, err := tx.ExecContext(ctx, `DELETE FROM host_listen WHERE target_id = ?`, targetID)
			return err
		}
		admin := make([]string, len(l.Admin))
		for i, x := range l.Admin {
			admin[i] = x.UI + " " + x.Listen
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO host_listen(target_id, complete, sources, admin) VALUES (?, ?, ?, ?)
ON CONFLICT(target_id) DO UPDATE SET complete = excluded.complete, sources = excluded.sources, admin = excluded.admin
WHERE complete IS NOT excluded.complete OR sources IS NOT excluded.sources OR admin IS NOT excluded.admin`,
			targetID, l.Complete, strings.Join(l.Sources, " "), strings.Join(admin, "\n"))
		return err
	})
}

// loadHostListen lit les relevés d'écoute, par cible.
func (s *Store) loadHostListen(ctx context.Context) (map[string]hostListen, error) {
	out := map[string]hostListen{}
	err := s.each(ctx, `SELECT target_id, complete, sources, admin FROM host_listen`, func(r *sql.Rows) error {
		var id, src, admin string
		var h hostListen
		if err := r.Scan(&id, &h.complete, &src, &admin); err != nil {
			return err
		}
		h.sources = strings.Fields(src)
		for _, l := range strings.Split(admin, "\n") {
			if ui, listen, ok := strings.Cut(l, " "); ok {
				h.admin = append(h.admin, report.AdminListen{UI: ui, Listen: listen})
			}
		}
		out[id] = h
		return nil
	})
	return out, err
}

// addListening ajoute aux paquets qui écoutent (ListeningPackages) ceux du relevé d'écoute, et
// rend les cibles dont l'écoute est entièrement connue.
func addListening(listening map[string]map[string]bool, hl map[string]hostListen) (known map[string]bool) {
	known = map[string]bool{}
	for id, h := range hl {
		known[id] = h.complete
		for _, src := range h.sources {
			if listening[id] == nil {
				listening[id] = map[string]bool{}
			}
			listening[id][src] = true
		}
	}
	return known
}
