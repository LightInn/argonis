package collector

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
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

// gappyOSV : openssl a deux fiches, dont une qu'OSV ne sert pas (404, fiche retirée de son
// index) ; gets compte les téléchargements de l'autre.
type gappyOSV struct {
	fakeOSV

	gets int
}

func (f *gappyOSV) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(pkgs))
	for i, p := range pkgs {
		if p.Name == "openssl" {
			out[i] = []osv.Ref{{ID: "DEBIAN-CVE-2026-2222", Modified: f.mod}, {ID: "DEBIAN-CVE-2026-9999", Modified: f.mod}}
		}
	}
	return out, nil
}

func (f *gappyOSV) GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	if id == "DEBIAN-CVE-2026-9999" {
		return nil, nil, errors.New("HTTP 404")
	}
	f.gets++
	return f.fakeOSV.GetVuln(ctx, id)
}

// Une fiche introuvable ne doit pas faire retélécharger les autres fiches du paquet à chaque
// tour : le paquet garde ses autres failles rattachées. Avant, il n'était pas rattaché du tout ;
// ses fiches téléchargées, sans lien, partaient au nettoyage de l'inventaire suivant
// (PruneSources) et revenaient au tour d'après. Un noyau tout juste installé, dont une seule
// fiche manque chez OSV, retéléchargeait ainsi ses milliers de fiches à chaque tour.
func TestMissingSheetDoesNotRefetchTheOthers(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	fo := &gappyOSV{fakeOSV: fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}}
	c := &Collector{Store: st, OSV: fo, Node: "srv", Version: "v1", Interval: time.Hour}
	c.Inventorier = Inventorier{
		HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}, nil
		},
	}
	for range 3 {
		if err := c.Run(ctx, KindFull); err != nil {
			t.Fatal(err)
		}
	}
	if fo.gets != 1 {
		t.Fatalf("fiche à jour téléchargée %d fois en trois tours (une attendue)", fo.gets)
	}
	links, err := st.KnownLinks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := links[store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}]; len(got) != 1 || got["DEBIAN-CVE-2026-2222"] != "3.0.15-1~deb12u1" {
		t.Fatalf("liens d'openssl : %v (la fiche servie doit être rattachée)", got)
	}
	// La version du rapprochement est notée malgré la fiche manquante : sinon chaque tour
	// relirait toutes les fiches de la base.
	if v, _ := st.Meta(ctx, store.MetaMatchVersion); v != "v1" {
		t.Fatalf("version du rapprochement non notée : %q", v)
	}
	scans, _ := st.Scans(ctx, store.WholeFleet, 1)
	if len(scans) != 1 || !strings.Contains(scans[0].Message, "1 fiche") {
		t.Fatalf("la fiche introuvable doit rester signalée : %+v", scans)
	}
}

// Une fiche illisible en base est retéléchargée dans le même tour : sa date n'a pas bougé chez
// OSV, staleVulns ne la redemandait donc jamais, et le paquet gardait pour toujours son
// ancien lien (et l'analyse son avertissement).
func TestUnreadableSheetIsRefetched(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	fo := &fakeOSV{t: t, mod: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}
	c := &Collector{Store: st, OSV: fo, Node: "srv", Version: "v1", Interval: time.Hour}
	c.Inventorier = Inventorier{
		HostRoot: "/", HostName: "srv", TmpDir: t.TempDir(),
		ScanHost: func(context.Context, string) ([]inventory.Package, error) {
			return []inventory.Package{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1~deb12u2"}}, nil
		},
	}
	if err := c.Run(ctx, KindFull); err != nil {
		t.Fatal(err)
	}
	v, err := st.GetVuln(ctx, store.WholeFleet, "DEBIAN-CVE-2026-2222")
	if err != nil {
		t.Fatal(err)
	}
	v.Raw = "{illisible"
	if err := st.UpsertVuln(ctx, v); err != nil {
		t.Fatal(err)
	}
	c.Version = "v2" // relire toutes les fiches en base
	if err := c.Run(ctx, KindMatch); err != nil {
		t.Fatalf("la fiche illisible devait être retéléchargée : %v", err)
	}
	if fo.fetched != 2 {
		t.Fatalf("%d téléchargements (2 attendus)", fo.fetched)
	}
	if v, _ := st.GetVuln(ctx, store.WholeFleet, "DEBIAN-CVE-2026-2222"); v.Raw == "{illisible" {
		t.Fatal("la fiche en base doit être remplacée")
	}
}
