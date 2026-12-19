package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Deux cibles : une exposée (domaine Coolify), une interne. Trois failles.
func seedPriority(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:web", []Pkg{{Ecosystem: "npm", Name: "lodash", Version: "1"}, {Ecosystem: "npm", Name: "vite", Version: "5"}}, ""))
	must(t, st.ReplacePackages(ctx, "image:db", []Pkg{{Ecosystem: "Debian", Name: "openssl", Version: "3"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:web", Kind: "container", Name: "web", Source: "image:web", CoolifyFQDN: "https://blog.exemple.org"},
		{ID: "vps1/container:db", Kind: "container", Name: "db", Source: "image:db", PublicPorts: []string{"127.0.0.1:5432->5432/tcp"}},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-low", Severity: "MEDIUM", Score: 5.3, CVEs: []string{"CVE-2026-0001"}}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GHSA-kev", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2026-0002", "CVE-2026-0003"}}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CVE-2026-0004", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-0004"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "lodash", "1"}, []PkgVuln{{VulnID: "GHSA-low"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "vite", "5"}, []PkgVuln{{VulnID: "GHSA-kev", Fixed: "5.1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian", "openssl", "3"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2026-0004"}}))
	return st
}

func TestExposed(t *testing.T) {
	cases := []struct {
		ports []string
		fqdn  string
		want  bool
	}{
		{nil, "", false},
		{[]string{"127.0.0.1:8080->80/tcp", "[::1]:8080->80/tcp"}, "", false},
		{[]string{"0.0.0.0:443->443/tcp"}, "", true},
		{[]string{"[::]:443->443/tcp"}, "", true},
		{[]string{"203.0.113.7:22->22/tcp"}, "", true},
		{nil, "https://app.exemple.org", true},
	}
	for _, c := range cases {
		if got := Exposed(c.ports, c.fqdn); got != c.want {
			t.Errorf("Exposed(%v, %q) = %v", c.ports, c.fqdn, got)
		}
	}
}

func TestPriority(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	fs, err := st.Findings(ctx, FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.VulnID] = f
	}
	// Sans renseignements : gravité × 4, +10 si exposée.
	if p := got["DEBIAN-CVE-2026-0004"].Priority; p != 39 { // 9.8 × 4, interne
		t.Errorf("openssl : %d", p)
	}
	if p := got["GHSA-kev"].Priority; p != 40 { // 7.5 × 4 + 10
		t.Errorf("vite : %d", p)
	}
	if !got["GHSA-kev"].Exposed || got["DEBIAN-CVE-2026-0004"].Exposed {
		t.Error("exposition mal calculée")
	}

	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-0003", Ransomware: true}}))
	cves, err := st.CVEsForEPSS(ctx, time.Hour)
	must(t, err)
	if len(cves) != 4 {
		t.Fatalf("CVE sans EPSS : %v", cves)
	}
	must(t, st.SaveEPSS(ctx, cves, []intel.EPSS{{CVE: "CVE-2026-0002", Score: 0.9, Percentile: 0.99}, {CVE: "CVE-2026-0001", Score: 0.05}}))
	if cves, _ := st.CVEsForEPSS(ctx, time.Hour); len(cves) != 0 {
		t.Errorf("CVE redemandées alors que fraîches : %v", cves)
	}

	fs, err = st.Findings(ctx, FindingFilter{})
	must(t, err)
	if fs[0].VulnID != "GHSA-kev" {
		t.Fatalf("la faille exploitée devrait passer en tête : %v", fs[0].VulnID)
	}
	k := fs[0]
	// 30 + 30 (KEV) + 20 (EPSS 0.9, plafonné) + 10 = 90
	if k.Priority != 90 || k.Level() != PriorityUrgent || !k.KEV || !k.Ransomware || k.EPSS != 0.9 {
		t.Errorf("vite : %+v", k)
	}
	for _, f := range fs {
		if f.VulnID == "GHSA-low" && (f.Priority != 33 || f.EPSS != 0.05) { // 21.2 + 2 + 10
			t.Errorf("lodash : %d (EPSS %v)", f.Priority, f.EPSS)
		}
	}

	urgent, err := st.Findings(ctx, FindingFilter{Priority: PriorityUrgent})
	must(t, err)
	kev, err := st.Findings(ctx, FindingFilter{KEVOnly: true})
	must(t, err)
	if len(urgent) != 1 || len(kev) != 1 {
		t.Errorf("filtres : %d urgentes, %d KEV", len(urgent), len(kev))
	}
	ov, err := st.Overview(ctx)
	must(t, err)
	if ov.Urgent != 1 || ov.Exploited != 1 || ov.Feeds["kev"].Count != 1 || ov.Feeds["epss"].Count != 2 {
		t.Errorf("overview : %+v", ov)
	}
}

func TestNotifiedOnce(t *testing.T) {
	ctx := context.Background()
	st := seedPriority(t)
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	fresh, err := st.Unnotified(ctx, "h1", fs)
	must(t, err)
	if len(fresh) != 3 {
		t.Fatalf("%d nouveaux", len(fresh))
	}
	must(t, st.MarkNotified(ctx, "h1", fresh))
	if fresh, _ := st.Unnotified(ctx, "h1", fs); len(fresh) != 0 {
		t.Errorf("déjà signalés : %d", len(fresh))
	}
	if fresh, _ := st.Unnotified(ctx, "h2", fs); len(fresh) != 3 {
		t.Errorf("autre destination : %d", len(fresh))
	}
	// La faille passe dans KEV : sa priorité monte, elle est signalée de nouveau.
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-0004"}}))
	fs, _ = st.Findings(ctx, FindingFilter{})
	fresh, _ = st.Unnotified(ctx, "h1", fs)
	if len(fresh) != 1 || fresh[0].VulnID != "DEBIAN-CVE-2026-0004" {
		t.Errorf("après KEV : %+v", fresh)
	}
}

func TestBackfillVulnCVEs(t *testing.T) {
	st := openTest(t)
	_, err := st.db.ExecContext(t.Context(), `INSERT INTO vulns(id, severity, cves) VALUES ('OLD-1', 'HIGH', 'CVE-1,CVE-2')`)
	must(t, err)
	must(t, backfillVulnCVEs(t.Context(), st.db))
	var n int
	must(t, st.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM vuln_cves WHERE vuln_id='OLD-1'`).Scan(&n))
	if n != 2 {
		t.Errorf("%d CVE reprises", n)
	}
}
