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

// hostListen : le relevé d'écoute d'une cible.
type hostListen struct {
	complete bool
	sources  []string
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
		_, err := tx.ExecContext(ctx, `INSERT INTO host_listen(target_id, complete, sources) VALUES (?, ?, ?)
ON CONFLICT(target_id) DO UPDATE SET complete = excluded.complete, sources = excluded.sources
WHERE complete IS NOT excluded.complete OR sources IS NOT excluded.sources`,
			targetID, l.Complete, strings.Join(l.Sources, " "))
		return err
	})
}

// loadHostListen lit les relevés d'écoute, par cible.
func (s *Store) loadHostListen(ctx context.Context) (map[string]hostListen, error) {
	out := map[string]hostListen{}
	err := s.each(ctx, `SELECT target_id, complete, sources FROM host_listen`, func(r *sql.Rows) error {
		var id, src string
		var h hostListen
		if err := r.Scan(&id, &h.complete, &src); err != nil {
			return err
		}
		h.sources = strings.Fields(src)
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
