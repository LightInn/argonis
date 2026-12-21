package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
)

// Issue 39 : le module principal d'un binaire Go compilé sans version (« (devel) ») prend celle
// de son image, lue sur ses références (inventory.MainVersion). Une image n'est inventoriée
// qu'une fois : si un conteneur lancé plus tard sous un tag de version la rend lisible,
// l'ingestion la lui rend (ingest.resolveDevel) sans nouvel inventaire. sources.go_devel garde
// les modules à résoudre : le tour ordinaire ne lit que cette petite table.

// DevelImage : une source dont des modules Go sont restés sans version, avec ce que l'image dit
// d'elle-même (étiquettes OCI de dépôt et de version).
type DevelImage struct {
	Source  string
	Modules []string
	Origin  string // org.opencontainers.image.source
	Version string // org.opencontainers.image.version, telle que lue
}

// goDevel : les modules Go sans version d'un inventaire, triés, un par ligne. Dans un binaire
// Go, seul le module principal peut être sans version (les dépendances en ont une, un
// remplacement local est écarté à l'inventaire).
func goDevel(pkgs []Pkg) string {
	var mods []string
	for _, p := range pkgs {
		if relevance.UnknownVersion(p.Ecosystem, p.Version) && !slices.Contains(mods, p.Name) {
			mods = append(mods, p.Name)
		}
	}
	slices.Sort(mods)
	return strings.Join(mods, "\n")
}

// DevelImages : les sources dont l'identifiant commence par prefix (les images d'une machine)
// et qui ont un module Go sans version.
func (s *Store) DevelImages(ctx context.Context, prefix string) ([]DevelImage, error) {
	var out []DevelImage
	err := s.each(ctx, `SELECT id, go_devel, origin, oci_version FROM sources WHERE go_devel <> '' AND error = '' AND substr(id, 1, ?) = ?`,
		func(r *sql.Rows) error {
			var d DevelImage
			var mods string
			if err := r.Scan(&d.Source, &mods, &d.Origin, &d.Version); err != nil {
				return err
			}
			d.Modules = strings.Split(mods, "\n")
			out = append(out, d)
			return nil
		}, len(prefix), prefix)
	return out, err
}

// SetImageVersion enregistre l'étiquette OCI de version de l'image de la source ("" : absente).
// Une valeur trop longue pour être une version est ignorée.
func (s *Store) SetImageVersion(ctx context.Context, source, version string) error {
	if len(version) > 64 || strings.ContainsFunc(version, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		version = ""
	}
	_, err := s.exec(ctx, `UPDATE sources SET oci_version = ? WHERE id = ? AND oci_version <> ?`, version, source, version)
	return err
}

// ResolveDevel donne au module Go sans version de la source la version lue sur son image. Le
// rapprochement qui suit l'ingestion la compare aux avis comme celle de tout paquet.
func (s *Store) ResolveDevel(ctx context.Context, source, module, version string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE packages SET version = ? WHERE source = ? AND ecosystem = 'Go' AND name = ? AND version = ?`,
			version, source, module, relevance.GoDevel)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE data_gen SET n = n + 1 WHERE id = 1`); err != nil {
				return err
			}
		}
		var mods string
		if err := tx.QueryRowContext(ctx, `SELECT go_devel FROM sources WHERE id = ?`, source).Scan(&mods); err != nil {
			return err
		}
		left := slices.DeleteFunc(strings.Split(mods, "\n"), func(m string) bool { return m == module || m == "" })
		_, err = tx.ExecContext(ctx, `UPDATE sources SET go_devel = ? WHERE id = ?`, strings.Join(left, "\n"), source)
		return err
	})
}
