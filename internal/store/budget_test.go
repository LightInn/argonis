package store_test

import (
	"context"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Budgets de performance du calcul des constats, sur le jeu « Realistic » (75 000 constats).
// Ils échouent quand une modification fait régresser la mémoire au-delà d'une marge
// d'environ 30 % sur la mesure de référence (en commentaire : avant optimisation → référence).
// Les octets alloués ne dépendent pas de la machine, contrairement aux durées : la CI les
// compare sans faux positif. Relever un budget se justifie dans le message de commit ; les
// mesures en conditions réelles (binaire, processus) sont dans tools/perf.
const (
	budgetFindingSize  = 192       // octets par constat (600 → 168) : parties partagées par pointeur
	budgetSnapshot     = 80 << 20  // alloué par un calcul des constats (93 → 62 Mo)
	budgetColdSnapshot = 75 << 20  // premier calcul d'un processus neuf (58 Mo ; sans classement rangé, + 7 à 12 s de CPU sur 300 cibles)
	budgetActions      = 95 << 20  // alloué par le plan d'action (74 Mo)
	budgetHistory      = 165 << 20 // alloué par la comparaison d'après analyse (194 → 130 Mo)
	budgetSnapRetained = 32 << 20  // gardé en mémoire par l'instantané en cache (54 → 22 Mo)
)

func TestBudgets(t *testing.T) {
	if testing.Short() {
		t.Skip("budgets : jeu de 75 000 constats, ignoré avec -short")
	}
	if got := reflect.TypeFor[store.Finding]().Size(); got > budgetFindingSize {
		t.Errorf("taille d'un constat : %d octets, budget %d (une copie de cible, faille ou paquet a-t-elle remplacé un pointeur ?)", got, budgetFindingSize)
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "budget.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := storetest.Seed(ctx, st, storetest.Realistic, 1); err != nil {
		t.Fatal(err)
	}
	check := func(name string, budget uint64, f func() error) {
		t.Helper()
		if err := f(); err != nil { // caches dérivés (textes des failles) remplis
			t.Fatal(err)
		}
		var err error
		got := allocated(func() { err = f() })
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%-28s %6.1f Mo alloués (budget %d Mo)", name, mib(got), budget>>20)
		if got > budget {
			t.Errorf("%s : %.1f Mo alloués, budget %d Mo", name, mib(got), budget>>20)
		}
	}
	// Un processus qui démarre (le dashboard) : le classement du texte des fiches est lu avec
	// elles, aucune expression régulière ne repasse sur les textes (7 s à 12 s de CPU avant,
	// sur le banc des verrous et sur un parc de 300 cibles).
	store.ResetDerivedCache()
	var coldErr error
	cold := allocated(func() { _, coldErr = st.Findings(ctx, store.FindingFilter{Limit: 1}) })
	if coldErr != nil {
		t.Fatal(coldErr)
	}
	t.Logf("%-28s %6.1f Mo alloués (budget %d Mo)", "premier calcul (démarrage)", mib(cold), budgetColdSnapshot>>20)
	if cold > budgetColdSnapshot {
		t.Errorf("premier calcul : %.1f Mo alloués, budget %d Mo", mib(cold), budgetColdSnapshot>>20)
	}
	if n := store.DerivedComputed(); n != 0 {
		t.Errorf("premier calcul : %d passages des règles de texte, aucun attendu (classement rangé avec la fiche)", n)
	}
	check("calcul des constats", budgetSnapshot, func() error {
		_, err := st.Findings(ctx, store.FindingFilter{Limit: 1})
		return err
	})
	check("plan d'action", budgetActions, func() error {
		_, err := st.Actions(ctx, "", "")
		return err
	})
	check("historique", budgetHistory, func() error { return st.RecordHistory(ctx) })

	st.EnableReadCache(time.Hour, 4)
	runtime.GC() //nolint:revive // mémoire retenue : partir d'un tas propre
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	if _, err := st.Findings(ctx, store.FindingFilter{Limit: 1}); err != nil {
		t.Fatal(err)
	}
	runtime.GC() //nolint:revive // idem, l'instantané seul reste
	runtime.ReadMemStats(&m1)
	var retained uint64
	if m1.HeapAlloc > m0.HeapAlloc {
		retained = m1.HeapAlloc - m0.HeapAlloc
	}
	t.Logf("%-28s %6.1f Mo retenus (budget %d Mo)", "instantané en cache", mib(retained), budgetSnapRetained>>20)
	if retained > budgetSnapRetained {
		t.Errorf("instantané en cache : %.1f Mo retenus, budget %d Mo", mib(retained), budgetSnapRetained>>20)
	}
}

// allocated : octets alloués par f (compteur cumulé du runtime, insensible au ramasse-miettes).
// Les tests de ce paquet ne sont pas parallèles : rien d'autre n'alloue pendant la mesure.
func allocated(f func()) uint64 {
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	f()
	runtime.ReadMemStats(&m1)
	return m1.TotalAlloc - m0.TotalAlloc
}

func mib(n uint64) float64 { return float64(n) / (1 << 20) }
