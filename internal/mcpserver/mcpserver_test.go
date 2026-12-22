package mcpserver

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
)

func seed(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}, {Ecosystem: "npm", Name: "lodash", Version: "1"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:web", Kind: "container", Name: "web-1", Source: "image:web",
		CoolifyUUID: "abc", CoolifyName: "blog", CoolifyFQDN: "https://blog.exemple.org", CoolifyGit: "me/blog main abc1234",
	}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-kev", Summary: "lecture de fichiers", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-9"}}))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-low", Severity: "LOW", Score: 2}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5"}, []store.PkgVuln{{VulnID: "GHSA-kev", Fixed: "5.1"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "1"}, []store.PkgVuln{{VulnID: "GHSA-low"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}}))
	return path
}

func connect(t *testing.T, st *store.Store) *mcp.ClientSession {
	t.Helper()
	ctx := context.Background()
	ct, stt := mcp.NewInMemoryTransports()
	srv := New(st, "vps1", "test")
	if _, err := srv.Connect(ctx, stt, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any, out any) *mcp.CallToolResult {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && !res.IsError {
		b, _ := json.Marshal(res.StructuredContent)
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func TestTools(t *testing.T) {
	st, err := store.OpenReadOnly(context.Background(), seed(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cs := connect(t, st)

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 6 {
		t.Fatalf("outils : %v %v", tools, err)
	}
	for _, tl := range tools.Tools {
		if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
			t.Errorf("%s non marqué en lecture seule", tl.Name)
		}
	}

	var sum struct {
		Urgent, Exploited int
		TargetsTotal      int `json:"targets_total"`
		Targets           []struct{ ID, Application string }
	}
	call(t, cs, "argonis_summary", nil, &sum)
	if sum.Exploited != 1 || sum.TargetsTotal != 1 || len(sum.Targets) != 0 {
		t.Errorf("synthèse : %+v", sum)
	}
	call(t, cs, "argonis_summary", map[string]any{"query": "BLOG"}, &sum)
	if len(sum.Targets) != 1 || sum.Targets[0].Application != "blog" {
		t.Errorf("cibles demandées : %+v", sum)
	}

	var fo FindingsOutput
	call(t, cs, "argonis_findings", map[string]any{"limit": 1}, &fo)
	if len(fo.Findings) != 1 || !fo.Truncated || fo.Findings[0].VulnID != "GHSA-kev" || !fo.Findings[0].KEV || !fo.Findings[0].FixAvailable {
		t.Errorf("constats : %+v", fo)
	}
	call(t, cs, "argonis_findings", map[string]any{"kev": true}, &fo)
	if len(fo.Findings) != 1 || fo.Truncated {
		t.Errorf("KEV : %+v", fo)
	}
	if res := call(t, cs, "argonis_findings", map[string]any{"priority": "max"}, nil); !res.IsError {
		t.Error("priorité inconnue acceptée")
	}

	var to TargetOutput
	call(t, cs, "argonis_target", map[string]any{"id": "vps1/container:web"}, &to)
	if to.Coolify == nil || to.Coolify.Name != "blog" || !to.Exposed || len(to.Findings) != 2 {
		t.Errorf("cible : %+v", to)
	}
	res := call(t, cs, "argonis_target", map[string]any{"id": "nope"}, nil)
	if !res.IsError {
		t.Error("cible inconnue acceptée")
	}

	var vo VulnOutput
	call(t, cs, "argonis_vuln", map[string]any{"id": "CVE-2026-9"}, &vo)
	if vo.ID != "GHSA-kev" || len(vo.Findings) != 1 {
		t.Errorf("fiche par CVE : %+v", vo)
	}
	var ro remote.Remediation
	call(t, cs, "argonis_remediation", map[string]any{"target": "vps1/container:web", "vuln": "GHSA-kev"}, &ro)
	if ro.Stage == "" || len(ro.Remedies) != 6 || ro.Finding.VulnID != "GHSA-kev" {
		t.Errorf("remédiation : %+v", ro)
	}
	if res := call(t, cs, "argonis_remediation", map[string]any{"target": "vps1/container:web", "vuln": "nope"}, nil); !res.IsError {
		t.Error("constat inconnu accepté")
	}
	res = call(t, cs, "argonis_vuln", map[string]any{"id": "CVE-1999-0001"}, nil)
	if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "inconnue") {
		t.Errorf("faille inconnue : %+v", res)
	}
}

func TestReadOnly(t *testing.T) {
	st, err := store.OpenReadOnly(context.Background(), seed(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.RequestScan(context.Background(), "full"); err == nil {
		t.Error("écriture acceptée sur une base en lecture seule")
	}
	if _, err := store.OpenReadOnly(context.Background(), filepath.Join(t.TempDir(), "absente.db")); err == nil {
		t.Error("base absente acceptée")
	}
}

func TestMCPIntrusionReadOnlyAndOutput(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	w, err := store.Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	if _, err := w.RecordIntrusion(ctx, "vps1.vm", map[string]bool{"comptes": true}, []store.IntrusionObs{
		{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor (UID 0)"},
	}, at); err != nil {
		t.Fatal(err)
	}
	if err := w.SaveIntrusionRun(ctx, store.IntrusionRun{Node: "vps1.vm", StartedAt: at, FinishedAt: at.Add(time.Second), OK: true, Files: 3}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	st, err := store.OpenReadOnly(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cs := connect(t, st)

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tl := range tools.Tools {
		if strings.Contains(tl.Name, "intrusion") {
			n++
			if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
				t.Errorf("%s doit être en lecture seule", tl.Name)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d outils d'intrusion : valider ou trier est un geste humain, pas un outil", n)
	}
	var out remote.IntrusionReport
	call(t, cs, "argonis_intrusion", nil, &out)
	if len(out.Nodes) != 1 || out.Nodes[0].Node != "vps1.vm" || out.Nodes[0].LastRun == nil || out.Nodes[0].LastRun.Files != 3 ||
		len(out.Signals) != 1 || out.Signals[0].Key != "uid0:toor" {
		t.Fatalf("rapport = %+v", out)
	}
	call(t, cs, "argonis_intrusion", map[string]any{"node": "autre"}, &out)
	if len(out.Signals) != 0 {
		t.Fatalf("filtre par machine : %+v", out)
	}
}

// Par défaut, une référence en attente se résume à ce qui mérite un regard ; expected=true
// détaille aussi les éléments d'origine.
func TestMCPIntrusionPendingReviewFirst(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	w, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)
	if _, err := w.RecordIntrusion(ctx, "vps1", map[string]bool{"comptes": true}, []store.IntrusionObs{
		{Check: "comptes", Key: "user:alice", Kind: "state", Severity: "haute", Title: "Compte alice", Fingerprint: "1", Reason: "compte de connexion"},
		{Check: "comptes", Key: "user:daemon", Kind: "state", Severity: "haute", Title: "Compte daemon", Fingerprint: "2", Expected: true, Reason: "compte système"},
		{Check: "comptes", Key: "user:sshd", Kind: "state", Severity: "haute", Title: "Compte sshd", Fingerprint: "3", Expected: true, Reason: "compte système"},
	}, at); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	st, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	cs := connect(t, st)
	var out remote.IntrusionReport
	call(t, cs, "argonis_intrusion", nil, &out)
	n := out.Nodes[0]
	if len(n.PendingEntries) != 1 || n.PendingEntries[0].Key != "user:alice" || n.PendingReview != 1 || n.PendingExpected != 2 || n.PendingDigest != "" {
		t.Fatalf("résumé = %+v", n)
	}
	call(t, cs, "argonis_intrusion", map[string]any{"expected": true}, &out)
	if n := out.Nodes[0]; len(n.PendingEntries) != 3 || n.PendingDigest == "" || !n.PendingEntries[2].Expected {
		t.Fatalf("détail = %+v", n)
	}
}
