package store

import (
	"context"
	"slices"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// La pertinence dit qu'un service est arrêté ou n'écoute qu'en local, sans masquer une
// faille exploitée en vrai ; les autres paquets de la machine ne sont pas touchés.
func TestServiceReachRelevance(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db3", []Pkg{
		{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"},
		{Ecosystem: "Debian:12", Name: "redis", Version: "5:7.0.15-1"},
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db3", []Target{{ID: "db3/host", Kind: KindHost, Name: "db3", Source: "host:db3"}}, ""))
	must(t, st.ReplaceServices(ctx, "db3/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "stopped", Binaries: []string{"postgresql-15"}},
		{Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:6379", "[::1]:6379"}, Binaries: []string{"redis-server"}},
	}))
	net := `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
	for _, v := range []Vuln{
		{ID: "PG-1", Severity: "HIGH", Score: 8, Raw: net},
		{ID: "PG-KEV", Severity: "HIGH", Score: 8, Raw: net, CVEs: []string{"CVE-2026-1"}},
		{ID: "REDIS-1", Severity: "HIGH", Score: 8, Raw: net},
		{ID: "SSL-1", Severity: "HIGH", Score: 8, Raw: net},
	} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1"}, []PkgVuln{{VulnID: "PG-1", Fixed: "15.5-1"}, {VulnID: "PG-KEV", Fixed: "15.5-1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "redis", "5:7.0.15-1"}, []PkgVuln{{VulnID: "REDIS-1", Fixed: "5:7.0.16-1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "SSL-1", Fixed: "3.0.2"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-1"}}))
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "db3/host"})
	must(t, err)
	want := map[string]struct{ level, code string }{
		"PG-1":    {relevance.Unlikely, "service_stopped"},
		"PG-KEV":  {relevance.Relevant, "kev"},
		"REDIS-1": {relevance.Unlikely, "service_loopback"},
		"SSL-1":   {relevance.Relevant, ""},
	}
	if len(fs) != len(want) {
		t.Fatalf("constats : %d", len(fs))
	}
	for _, f := range fs {
		w := want[f.VulnID]
		has := slices.ContainsFunc(f.Reasons, func(r relevance.Reason) bool { return r.Code == w.code })
		if f.Relevance != w.level || (w.code != "" && !has) {
			t.Errorf("%s : %s %+v", f.VulnID, f.Relevance, f.Reasons)
		}
	}
}
