package collector

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un rapprochement où rien ne change ne relit pas les fiches déjà rattachées : la version
// corrigée écrite vaut toujours. Une nouvelle version d'Argonis, ou un paquet nouveau, les
// relit. Pour le voir, la fiche en base est remplacée par une autre version corrigée sans
// changer sa date : seule une relecture la prend.
func TestMatchRereadsOnlyWhatChanged(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	fo := &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}
	host := []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}
	c := &Collector{Store: st, OSV: fo, Node: "srv", Version: "v1", Interval: time.Hour}
	c.Inventorier = Inventorier{
		HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) { return host, nil },
	}
	fixed := func() string {
		t.Helper()
		links, err := st.KnownLinks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return links[store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: host[0].Version}]["DEBIAN-CVE-2026-2222"]
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	if got := fixed(); got != "3.0.15-1~deb12u1" {
		t.Fatalf("premier tour : corrigée en %q", got)
	}

	raw, err := os.ReadFile("../osv/testdata/DEBIAN-test.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := st.GetVuln(ctx, store.WholeFleet, "DEBIAN-CVE-2026-2222")
	if err != nil {
		t.Fatal(err)
	}
	v.Raw = strings.Replace(string(raw), "3.0.15-1~deb12u1", "3.0.16-1~deb12u1", 1)
	if err := st.UpsertVuln(ctx, v); err != nil {
		t.Fatal(err)
	}
	if err := c.Run(ctx, KindMatch); err != nil {
		t.Fatal(err)
	}
	if got := fixed(); got != "3.0.15-1~deb12u1" || fo.fetched != 1 {
		t.Fatalf("tour sans changement : corrigée en %q (fiche relue), %d téléchargements", got, fo.fetched)
	}

	c.Version = "v2"
	if err := c.Run(ctx, KindMatch); err != nil {
		t.Fatal(err)
	}
	if got := fixed(); got != "3.0.16-1~deb12u1" {
		t.Fatalf("nouvelle version d'Argonis : corrigée en %q, la fiche devait être relue", got)
	}

	// Un paquet d'une autre version : sa paire n'a pas de lien, la fiche est relue pour lui.
	host = append(host, inventory.Package{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u3"})
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	links, _ := st.KnownLinks(ctx)
	if got := links[store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u3"}]["DEBIAN-CVE-2026-2222"]; got != "3.0.16-1~deb12u1" {
		t.Fatalf("paquet nouveau : corrigée en %q", got)
	}
	if fo.fetched != 1 {
		t.Fatalf("%d téléchargements : une fiche à jour ne se retélécharge pas", fo.fetched)
	}
}
