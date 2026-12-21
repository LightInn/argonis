package store

import (
	"context"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
)

// D'un regard : quels services tournent, lesquels sont ouverts sur Internet, en retard, en fin
// de support, et leurs failles pertinentes ouvertes.
func TestHostServicesView(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db4", []Pkg{
		{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"},
		{Ecosystem: "Debian:12", Name: "mongodb-org-server", Version: "5.0.20"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db4", []Target{{ID: "db4/host", Kind: KindHost, Name: "db4", Source: "host:db4"}}, ""))
	must(t, st.ReplaceServices(ctx, "db4/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}, Binaries: []string{"postgresql-15"}},
		{Name: "mongodb", Version: "5.0.20", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12", State: "stopped", Vendor: true, Binaries: []string{"mongodb-org-server"}},
		{Name: "redis", State: "running", Exe: "/usr/local/bin/redis-server", Listen: []string{"127.0.0.1:6379"}},
	}))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{
		"postgresql": {{Cycle: "15", Latest: "15.10"}},
		"mongodb":    {{Cycle: "5.0", Ended: true, Latest: "5.0.29"}},
	}))
	net := `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
	for _, v := range []Vuln{
		{ID: "PG-1", Severity: "HIGH", Score: 7, Raw: net},
		{ID: "PG-2", Severity: "CRITICAL", Score: 9.8, Raw: net, CVEs: []string{"CVE-2026-2"}},
		{ID: "PG-3", Severity: "HIGH", Score: 7, Raw: net},
		{ID: "MDB-1", Severity: "HIGH", Score: 7, Raw: net},
	} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1"}, []PkgVuln{{VulnID: "PG-1", Fixed: "15.5-1"}, {VulnID: "PG-2", Fixed: "15.5-1"}, {VulnID: "PG-3", Fixed: "15.5-1"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "mongodb-org-server", "5.0.20"}, []PkgVuln{{VulnID: "MDB-1", Fixed: "5.0.21"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-2"}}))
	must(t, st.SetTriage(ctx, "db4/host", "PG-3", StatusAccepted, "accepté", time.Time{}))

	v, err := st.HostServicesView(ctx, "db4/host")
	must(t, err)
	if len(v.List) != 3 {
		t.Fatalf("services : %+v", v.List)
	}
	byName := map[string]ServiceView{}
	for _, x := range v.List {
		byName[x.Name] = x
	}
	// PG-3 écartée par le suivi ; MDB-1 rangée en bruit (service arrêté).
	if pg := byName["postgresql"]; pg.Vulns != 2 || pg.Urgent != 1 || pg.Priority < 70 || !pg.Running() || !pg.Public || !pg.Behind() {
		t.Errorf("PostgreSQL : %+v", pg)
	}
	if mdb := byName["mongodb"]; mdb.Vulns != 0 || mdb.Running() || !mdb.Ended {
		t.Errorf("MongoDB : %+v", mdb)
	}
	if r := byName["redis"]; !r.LocalOnly() || r.Version != "" {
		t.Errorf("Redis : %+v", r)
	}
	want := ServicesSummary{Total: 3, Running: 2, Public: 1, Internet: 1, Behind: 1, Ended: 1, UnknownVersion: 1, Vulnerable: 1}
	if v.Summary != want {
		t.Errorf("compte : %+v, attendu %+v", v.Summary, want)
	}
	if v, err := st.HostServicesView(ctx, "absent"); err != nil || len(v.List) != 0 || v.Summary != (ServicesSummary{}) {
		t.Errorf("machine sans service : %+v %v", v, err)
	}
}
