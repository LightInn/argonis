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
		{Ecosystem: "Debian:12", Name: "openssh", Version: "1:9.2p1-2"},
		{Ecosystem: "Debian:12", Name: "mariadb", Version: "1:10.11.6-0"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db3", []Target{{ID: "db3/host", Kind: KindHost, Name: "db3", Source: "host:db3"}}, ""))
	must(t, st.ReplaceServices(ctx, "db3/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "stopped", Binaries: []string{"postgresql-15"}},
		{Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:6379", "[::1]:6379"}, Binaries: []string{"redis-server"}},
		// La source livre aussi le client ou la bibliothèque : l'état du serveur n'en dit rien.
		{Name: "openssh", Version: "9.2p1", Package: "openssh-server", Source: "openssh", Ecosystem: "Debian:12", State: "stopped", Binaries: []string{"openssh-server", "openssh-client"}},
		{Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:3306"}, Binaries: []string{"mariadb-server", "libmariadb3"}},
	}))
	net := `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
	for _, v := range []Vuln{
		{ID: "PG-1", Severity: "HIGH", Score: 8, Raw: net},
		{ID: "PG-KEV", Severity: "HIGH", Score: 8, Raw: net, CVEs: []string{"CVE-2026-1"}},
		{ID: "REDIS-1", Severity: "HIGH", Score: 8, Raw: net},
		{ID: "SSL-1", Severity: "HIGH", Score: 8, Raw: net},
		{ID: "SSH-1", Severity: "HIGH", Score: 8, Raw: net},
		{ID: "MARIA-1", Severity: "HIGH", Score: 8, Raw: net},
	} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1"}, []PkgVuln{{VulnID: "PG-1", Fixed: "15.5-1"}, {VulnID: "PG-KEV", Fixed: "15.5-1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "redis", "5:7.0.15-1"}, []PkgVuln{{VulnID: "REDIS-1", Fixed: "5:7.0.16-1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "SSL-1", Fixed: "3.0.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssh", "1:9.2p1-2"}, []PkgVuln{{VulnID: "SSH-1", Fixed: "1:9.2p1-2+deb12u3"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "mariadb", "1:10.11.6-0"}, []PkgVuln{{VulnID: "MARIA-1", Fixed: "1:10.11.11-0"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-1"}}))
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "db3/host"})
	must(t, err)
	want := map[string]struct{ level, code string }{
		"PG-1":    {relevance.Unlikely, "service_stopped"},
		"PG-KEV":  {relevance.Relevant, "kev"},
		"REDIS-1": {relevance.Unlikely, "service_loopback"},
		"SSL-1":   {relevance.Relevant, ""},
		"SSH-1":   {relevance.Relevant, ""},
		"MARIA-1": {relevance.Relevant, ""},
	}
	if len(fs) != len(want) {
		t.Fatalf("constats : %d", len(fs))
	}
	for _, f := range fs {
		w := want[f.VulnID]
		has := slices.ContainsFunc(f.Reasons, func(r relevance.Reason) bool { return r.Code == w.code })
		reached := slices.ContainsFunc(f.Reasons, func(r relevance.Reason) bool {
			return r.Code == "service_stopped" || r.Code == "service_loopback"
		})
		if f.Relevance != w.level || (w.code != "" && !has) || (w.code == "" && reached) {
			t.Errorf("%s : %s %+v", f.VulnID, f.Relevance, f.Reasons)
		}
	}
}
