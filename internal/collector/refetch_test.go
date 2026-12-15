package collector

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// OSV date ses fiches avec des fractions de seconde ; la base les garde à la seconde.
// Une fiche déjà connue ne doit pas être retéléchargée à chaque passage.
func TestKnownVulnNotRefetched(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.ReplacePackages(ctx, "image:x", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, ""); err != nil {
		t.Fatal(err)
	}
	fo := &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 123456789, time.UTC)}
	c := &Collector{Store: st, OSV: fo, Node: "srv"}
	for i := 0; i < 3; i++ {
		if err := c.Match(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if fo.fetched != 1 {
		t.Fatalf("fiche téléchargée %d fois au lieu d'une", fo.fetched)
	}
	// Une vraie modification, elle, doit être reprise.
	fo.mod = fo.mod.Add(time.Hour)
	if err := c.Match(ctx); err != nil {
		t.Fatal(err)
	}
	if fo.fetched != 2 {
		t.Fatalf("fiche modifiée non retéléchargée (%d)", fo.fetched)
	}
}
