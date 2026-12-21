package ingest

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Retour d'un vrai serveur : le principal passé en v0.20.0 (format d'inventaire 2 → 5) faisait
// refaire à un secondaire v0.19.0 toutes les images de ses 86 conteneurs, avec son ancien
// scanner, et le secondaire ne suivait le principal qu'à la fin de ce tour. Le principal ne
// redemande plus à un secondaire plus ancien que lui une image qu'il a déjà, et garde le format
// dans lequel elle a été lue : une fois à jour, le secondaire la relit dans le nouveau.
func TestOlderSecondaryIsNotAskedToRescan(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	joinSecondary(t, st, "machine-b")
	known := ImageSource("machine-b", "sha256:connue")
	// Lue sous le principal v0.19.0, au format 2.
	if err := st.ReplacePackagesAt(ctx, known, []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, "", 2); err != nil {
		t.Fatal(err)
	}
	send := func(version string, format int, images map[string]report.Inventory) {
		t.Helper()
		r := report.Report{
			HostName: "machine-b", Version: version, InventoryVersion: format, DockerOK: true, IntervalS: 3600, Images: images,
			Containers: []report.Container{
				{Name: "a", Image: "a", ImageID: "sha256:connue", State: "running"},
				{Name: "b", Image: "b", ImageID: "sha256:nouvelle", State: "running"},
			},
		}
		if err := Apply(ctx, st, "machine-b", store.RoleSecondary, r); err != nil {
			t.Fatal(err)
		}
	}
	missing := func(step string, want ...string) {
		t.Helper()
		got, err := MissingImages(ctx, st, "machine-b", []string{"sha256:connue", "sha256:nouvelle"})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s : images demandées %v, voulu %v", step, got, want)
		}
	}
	lodash := map[string]report.Inventory{"sha256:nouvelle": {Packages: []report.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}}}

	// Secondaire v0.19.0 (sans format dit) : seule l'image jamais lue lui est demandée.
	send("v0.19.0", 0, map[string]report.Inventory{})
	missing("secondaire plus ancien", "sha256:nouvelle")
	send("v0.19.0", 0, lodash)
	missing("secondaire plus ancien, image envoyée")

	// À jour, il dit son format : les deux images, lues dans l'ancien, sont à refaire, une fois.
	send("v0.20.1", store.InventoryVersion, map[string]report.Inventory{})
	missing("secondaire à jour", "sha256:connue", "sha256:nouvelle")
	send("v0.20.1", store.InventoryVersion, map[string]report.Inventory{
		"sha256:connue":   {Packages: []report.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}},
		"sha256:nouvelle": lodash["sha256:nouvelle"],
	})
	missing("secondaire à jour, images relues")
}

// Le format d'un envoi : dit par le secondaire, sinon déduit de sa version (v0.20.0 : 5 ; plus
// ancien : inconnu) ; celui du principal pour ses propres inventaires.
func TestInventoryOf(t *testing.T) {
	for _, c := range []struct {
		role    string
		version string
		format  int
		want    int
	}{
		{store.RoleSecondary, "v0.20.0", 0, 5},
		{store.RoleSecondary, "v0.19.0", 0, 0},
		{store.RoleSecondary, "", 0, 0},
		{store.RoleSecondary, "v0.20.1", store.InventoryVersion, store.InventoryVersion},
		{store.RoleSecondary, "v9.0.0", store.InventoryVersion + 3, store.InventoryVersion},
		{store.RolePrimary, "", 0, store.InventoryVersion},
	} {
		if got := inventoryOf(c.role, &report.Report{Version: c.version, InventoryVersion: c.format}); got != c.want {
			t.Errorf("%s %q format %d : %d, voulu %d", c.role, c.version, c.format, got, c.want)
		}
	}
}
