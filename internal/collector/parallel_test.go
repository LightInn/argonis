package collector

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

// flakyOSV connaît beaucoup de failles ; certaines fiches échouent.
type flakyOSV struct {
	inner  *fakeOSV
	n      int
	bad    map[string]bool
	active atomic.Int32
	peak   atomic.Int32
}

func id(i int) string { return "GHSA-par-" + string(rune('a'+i/26)) + string(rune('a'+i%26)) }

func (f *flakyOSV) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(pkgs))
	for i := range pkgs {
		out[i] = []osv.Ref{{ID: id(i % f.n), Modified: f.inner.mod}}
	}
	return out, nil
}

func (f *flakyOSV) GetVuln(ctx context.Context, i string) (*osvschema.Vulnerability, []byte, error) {
	n := f.active.Add(1)
	defer f.active.Add(-1)
	for {
		p := f.peak.Load()
		if n <= p || f.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(5 * time.Millisecond)
	if f.bad[i] {
		return nil, nil, errors.New("HTTP 500")
	}
	v, raw, err := f.inner.GetVuln(ctx, "GHSA-aaaa-bbbb-cccc")
	if err != nil {
		return nil, nil, err
	}
	v.Id = i
	return v, raw, nil
}

func TestMatchParallelAndPartialFailure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pkgs := make([]store.Pkg, 60)
	for i := range pkgs {
		pkgs[i] = store.Pkg{Ecosystem: "npm", Name: "p" + id(i), Version: "1.0.0"}
	}
	if err := st.SyncTargets(ctx, "srv", []store.Target{{ID: "host", Kind: "host", Name: "srv", Source: "host"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplacePackages(ctx, "host", pkgs, ""); err != nil {
		t.Fatal(err)
	}
	fo := &flakyOSV{inner: &fakeOSV{t: t, mod: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, n: 40, bad: map[string]bool{id(3): true}}
	c := &Collector{Store: st, OSV: fo, Workers: 8}
	err = c.Match(ctx)
	var partial *PartialError
	if !errors.As(err, &partial) || partial.Failed != 1 {
		t.Fatalf("erreur attendue: une fiche en échec, reçu %v", err)
	}
	if fo.peak.Load() < 2 {
		t.Fatalf("téléchargements non parallèles (pic %d)", fo.peak.Load())
	}
	// Les 39 autres fiches sont enregistrées malgré l'échec.
	if _, ok, _ := st.VulnModified(ctx, id(4)); !ok {
		t.Fatal("la fiche voisine n'a pas été enregistrée")
	}
	if _, ok, _ := st.VulnModified(ctx, id(3)); ok {
		t.Fatal("la fiche en échec ne devrait pas exister")
	}
	// Au passage suivant, la fiche réparée est la seule retéléchargée.
	fo.bad = nil
	before := fo.inner.fetched
	if err := c.Match(ctx); err != nil {
		t.Fatal(err)
	}
	if got := fo.inner.fetched - before; got != 1 {
		t.Fatalf("%d fiches retéléchargées au lieu d'une", got)
	}
}
