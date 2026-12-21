package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// Issue 39 : une base où les images sont déjà inventoriées retrouve, à l'ajout de la colonne,
// leurs modules Go sans version ; une fois la version rendue, la source n'en a plus.
func TestDevelImagesBackfillAndResolve(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := Open(ctx, path)
	must(t, err)
	must(t, st.ReplacePackages(ctx, "image:vps1:sha256:aa", []Pkg{
		{Ecosystem: "Go", Name: "github.com/grafana/grafana", Version: "(devel)"},
		{Ecosystem: "Go", Name: "stdlib", Version: "1.24.4"},
	}, ""))
	must(t, st.ReplacePackages(ctx, "image:vps2:sha256:bb", []Pkg{{Ecosystem: "Go", Name: "github.com/acme/outil", Version: "(devel)"}}, ""))
	must(t, st.Close())
	db, err := sql.Open("sqlite", "file:"+path)
	must(t, err)
	for _, q := range []string{ // la base d'avant : ni la colonne, ni les déclencheurs qui la lisent
		`DROP TRIGGER IF EXISTS gen_sources_insert`, `DROP TRIGGER IF EXISTS gen_sources_update`, `DROP TRIGGER IF EXISTS gen_sources_delete`,
		`ALTER TABLE sources DROP COLUMN go_devel`,
	} {
		_, err = db.ExecContext(ctx, q)
		must(t, err)
	}
	must(t, db.Close())

	st, err = Open(ctx, path)
	must(t, err)
	defer func() { _ = st.Close() }()
	imgs, err := st.DevelImages(ctx, "image:vps1:")
	must(t, err)
	if len(imgs) != 1 || imgs[0].Source != "image:vps1:sha256:aa" || len(imgs[0].Modules) != 1 || imgs[0].Modules[0] != "github.com/grafana/grafana" {
		t.Fatalf("rattrapage : %+v", imgs)
	}
	must(t, st.ResolveDevel(ctx, "image:vps1:sha256:aa", "github.com/grafana/grafana", "12.3.1"))
	if imgs, err = st.DevelImages(ctx, "image:vps1:"); err != nil || len(imgs) != 0 {
		t.Fatalf("après la version rendue : %+v %v", imgs, err)
	}
	keys, err := st.UniquePackages(ctx)
	must(t, err)
	if keys[0] != (PkgKey{"Go", "github.com/acme/outil", "(devel)"}) || keys[1] != (PkgKey{"Go", "github.com/grafana/grafana", "12.3.1"}) {
		t.Errorf("paquets : %+v", keys)
	}
}
