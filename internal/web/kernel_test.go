package web

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// kernelStore : un hôte Debian 13 dont le noyau qui tourne a douze failles sans correctif publié.
func kernelStore(t *testing.T) *store.Store {
	t.Helper()
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	key := store.PkgKey{Ecosystem: "Debian:13", Name: "linux", Version: "6.12.48-1"}
	must(st.ReplacePackages(ctx, "host:h1", []store.Pkg{{Ecosystem: key.Ecosystem, Name: key.Name, Version: key.Version, Location: "var/lib/dpkg/status"}}, ""))
	must(st.SyncTargets(ctx, "h1", []store.Target{{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running", KernelPkgs: []string{"linux 6.12.48-1"}}}, ""))
	var vs []store.PkgVuln
	for i := range 12 {
		id := fmt.Sprintf("DEBIAN-K%02d", i)
		must(st.UpsertVuln(ctx, store.Vuln{ID: id, Summary: "faille " + id, Severity: "HIGH", Score: 7.8}))
		vs = append(vs, store.PkgVuln{VulnID: id})
	}
	must(st.SetPackageVulns(ctx, key, vs))
	return st
}

// Failles : le noyau tient en une ligne, sans changer le total annoncé ; « fold=0 » la déplie.
// À faire : la machine est dite « rien à faire pour le noyau ».
func TestKernelFoldsInFailles(t *testing.T) {
	st := kernelStore(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	// Les mêmes chiffres partout : Aperçu (constats pertinents), À faire et l'API (en attente).
	ov, err := st.Overview(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	plan, err := st.Actions(t.Context(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if ov.Relevant.Total() != 12 || plan.Open != 12 || plan.Waiting != 12 || len(plan.Kernels) != 1 || plan.Kernels[0].Waiting != 12 {
		t.Errorf("aperçu %d, plan ouvert %d, en attente %d, noyau %+v", ov.Relevant.Total(), plan.Open, plan.Waiting, plan.Kernels)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/failles", nil)
	if !strings.Contains(body, "<em>12</em> failles") {
		t.Error("le total annoncé compte les failles repliées")
	}
	if n := strings.Count(body, `class="frow `); n != 1 || !strings.Contains(body, "frow-family family-kernel") || !strings.Contains(body, "DEBIAN-K11") {
		t.Errorf("%d lignes, famille du noyau attendue", n)
	}
	_, body, _ = get(t, h, "GET", "/failles?fold=0", nil)
	if n := strings.Count(body, `class="frow `); n != 12 {
		t.Errorf("liste dépliée : %d lignes", n)
	}
	_, body, _ = get(t, h, "GET", "/targets/h1%2Fhost", nil)
	if n := strings.Count(body, `class="frow `); n != 1 || !strings.Contains(body, "family-kernel") {
		t.Errorf("fiche de la machine : %d lignes", n)
	}
	_, body, _ = get(t, h, "GET", "/correctifs", nil)
	if !strings.Contains(body, "rien à faire pour le noyau avant le prochain noyau de la distribution. 12 failles attendent") {
		t.Error("À faire : le noyau en attente n'est pas dit")
	}
}

// Deux machines dont le noyau attend : un seul avis sur À faire, qui les nomme toutes deux.
func TestKernelWaitOneNotice(t *testing.T) {
	st := kernelStore(t)
	ctx := context.Background()
	if err := st.ReplacePackages(ctx, "host:h2", []store.Pkg{{Ecosystem: "Debian:13", Name: "linux", Version: "6.12.48-1", Location: "var/lib/dpkg/status"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "h2", []store.Target{{ID: "h2/host", Kind: "host", Name: "h2", Source: "host:h2", State: "running", KernelPkgs: []string{"linux 6.12.48-1"}}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/correctifs", nil)
	if n := strings.Count(body, "kernel-wait"); n != 1 || !strings.Contains(body, "noyau de 2 machines") || !strings.Contains(body, "<b>h1</b> : 12 failles attendent") || !strings.Contains(body, "<b>h2</b> : 12 failles attendent") {
		t.Errorf("%d avis noyau ; attendu un seul, nommant h1 et h2", n)
	}
}
