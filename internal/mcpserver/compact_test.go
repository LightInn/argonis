package mcpserver

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
)

func TestCompactFindings(t *testing.T) {
	many := make([]string, 120)
	for i := range many {
		many[i] = fmt.Sprint("CVE-2026-", i)
	}
	f := func(target, version, fixed string) remote.Finding {
		return remote.Finding{TargetID: target, Ecosystem: "npm", Package: "vite", VulnID: "GHSA-1", Version: version, Fixed: fixed, CVEs: many}
	}
	got := compactFindings([]remote.Finding{f("a", "5.0", "5.4"), f("a", "5.1", "5.4"), f("a", "4.0", "4.5"), f("a", "5.1", "5.4"), f("b", "5.0", "5.4")})
	if len(got) != 3 || !slices.Equal(got[0].Versions, []string{"5.0", "5.1"}) || got[1].Versions != nil || got[2].TargetID != "b" {
		t.Fatalf("versions : %+v", got)
	}
	if len(got[0].CVEs) != maxIDs || got[0].CVEsTotal != 120 || len(many) != 120 {
		t.Errorf("CVE : %d sur %d", len(got[0].CVEs), got[0].CVEsTotal)
	}
}

// Une grande flotte : la vue d'ensemble tient dans une réponse, les cibles se lisent par pages.
func TestSummaryStaysSmall(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ts := make([]store.Target, 430)
	for i := range ts {
		ts[i] = store.Target{ID: fmt.Sprintf("n/container:%03d", i), Kind: store.KindContainer, Name: fmt.Sprintf("app-%03d", i), Image: "app:1", State: "running"}
	}
	if err := st.SyncTargets(ctx, "n", ts, ""); err != nil {
		t.Fatal(err)
	}
	cs := connect(t, st)
	size := func(args map[string]any, out *SummaryOutput) int {
		*out = SummaryOutput{}
		n := 0
		for _, c := range call(t, cs, "argonis_summary", args, out).Content {
			b, _ := c.MarshalJSON()
			n += len(b)
		}
		return n
	}
	var out SummaryOutput
	if n := size(nil, &out); n > 10_000 || out.TargetsTotal != 430 || out.Targets != nil {
		t.Errorf("%d caractères, %d cibles", n, out.TargetsTotal)
	}
	if n := size(map[string]any{"targets": true, "offset": 400, "limit": 20}, &out); n > 20_000 || len(out.Targets) != 20 || out.NextOffset != 420 {
		t.Errorf("page : %d caractères, %d cibles, suite %d", n, len(out.Targets), out.NextOffset)
	}
	size(map[string]any{"targets": true, "offset": 420}, &out)
	if len(out.Targets) != 10 || out.NextOffset != 0 {
		t.Errorf("dernière page : %d cibles, suite %d", len(out.Targets), out.NextOffset)
	}
}
