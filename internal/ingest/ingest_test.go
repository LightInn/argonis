package ingest

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

func TestStableName(t *testing.T) {
	for in, want := range map[string]string{
		"app123-104512345678":                      "app123",
		"pw8s0ckogsks0cgcg4ccc8so-20261215T090115": "pw8s0ckogsks0cgcg4ccc8so",
		"received-1-6dm2ebesczuc2oo50dbcdoev":      "received-1-6dm2ebesczuc2oo50dbcdoev",
		"buildx_buildkit_coolify-railpack0":        "buildx_buildkit_coolify-railpack0",
		"umami-svc456":                             "umami-svc456",
		"postgres-16":                              "postgres-16",
	} {
		if got := StableName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if TargetID("vps2", "container", "app123-104512345678") != "vps2/container:app123" || TargetID("vps2", "host", "") != "vps2/host" {
		t.Error("TargetID")
	}
}

func TestValidNodeName(t *testing.T) {
	for n, want := range map[string]bool{"vps-2.example": true, "a": true, "": false, "-x": false, "a/b": false, "x y": false} {
		if ValidNodeName(n) != want {
			t.Errorf("%q", n)
		}
	}
}

func TestFactsSurviveIngest(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	linked := make([]string, report.MaxLinkedPaths+10)
	for i := range linked {
		linked[i] = fmt.Sprintf("example.com/m/p%d", i)
	}
	r := report.Report{Host: report.Inventory{Packages: []report.Package{
		{Ecosystem: "Go", Name: "stdlib", Version: "1.22.0", Location: "usr/local/bin/tool", Reach: true, Linked: linked},
		{Ecosystem: "npm", Name: "jest", Version: "29.0.0", DevOnly: true, LayerCmd: strings.Repeat("x", 2000)},
	}}}
	if err := Apply(ctx, st, "vps1", "primary", r); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "GO-1", Severity: "HIGH", Score: 7.5, Raw: `{"affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"example.com/m/p99999"}]}}]}`}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Go", Name: "stdlib", Version: "1.22.0"}, []store.PkgVuln{{VulnID: "GO-1"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-j", Severity: "HIGH", Score: 7.5}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "jest", Version: "29.0.0"}, []store.PkgVuln{{VulnID: "GHSA-j"}}); err != nil {
		t.Fatal(err)
	}
	fs, err := st.Findings(ctx, store.FindingFilter{Limit: 10})
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %v", fs, err)
	}
	for _, f := range fs {
		switch f.Package {
		case "stdlib":
			// p99999 dépasse la limite de 3000 : coupé, donc absent des packages liés.
			if f.Relevance != "unused" || f.Reasons[0].Code != "go_not_linked" || f.Reasons[0].Basis != "detected" {
				t.Errorf("stdlib: %s %+v", f.Relevance, f.Reasons)
			}
		case "jest":
			if f.Relevance != "unlikely" || f.Reasons[0].Code != "dev_only" {
				t.Errorf("jest: %s %+v", f.Relevance, f.Reasons)
			}
		}
	}
}
