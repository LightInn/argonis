package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
)

func TestHistoryPage(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if code, body, _ := get(t, h, "GET", "/historique", nil); code != 200 || !strings.Contains(body, "Le suivi commence") || !strings.Contains(body, `aria-current="page">Historique`) {
		t.Fatalf("avant le suivi %d :\n%s", code, body)
	}

	ctx := context.Background()
	if err := st.RecordHistory(ctx); err != nil {
		t.Fatal(err)
	}
	// lodash est monté : la faille disparaît.
	if err := st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordHistory(ctx); err != nil {
		t.Fatal(err)
	}
	code, body, _ := get(t, h, "GET", "/historique", nil)
	for _, want := range []string{"GHSA-aaaa-bbbb-cccc", "4.17.15", "→ <b>4.17.21</b>", "corrigée", "Aujourd&#39;hui", "traitées aujourd'hui", "<svg", "Mon &lt;blog&gt;"} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("%q absent (%d)", want, code)
		}
	}
	if _, body, _ = get(t, h, "GET", "/historique?kind=new&period=all", nil); strings.Contains(body, "GHSA-aaaa-bbbb-cccc") {
		t.Error("filtre « nouvelles » : la correction ne doit pas y être")
	}
}
