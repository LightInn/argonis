package remote

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// La vue d'ensemble donne, pour chaque machine, ses services d'un regard et leur compte
// (champs ajoutés) ; un serveur sans paquet dit d'où vient sa version.
func TestServicesInSummary(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.st.ReplacePackages(ctx, "host:db1", []store.Pkg{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}, ""))
	must(e.st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1"}}, ""))
	must(e.st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}, Binaries: []string{"postgresql-15"}},
		{Name: "nginx", Version: "1.25.3", VersionFrom: "path", State: "running", Exe: "/opt/nginx-1.25.3/sbin/nginx", Listen: []string{"127.0.0.1:8080"}},
	}))
	must(e.st.UpsertVuln(ctx, store.Vuln{ID: "PG-1", Severity: "HIGH", Score: 7.5, Raw: `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`}))
	must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}, []store.PkgVuln{{VulnID: "PG-1", Fixed: "15.5-1"}}))
	must(e.st.ReplaceEOL(ctx, map[string][]store.EOLCycle{"postgresql": {{Cycle: "15", Latest: "15.10"}}}))

	sum, err := BuildSummary(ctx, e.st, "i", "v")
	must(err)
	var host *Target
	for i := range sum.Targets {
		if sum.Targets[i].ID == "db1/host" {
			host = &sum.Targets[i]
		}
	}
	if host == nil || len(host.Services) != 2 || host.ServicesSummary == nil {
		t.Fatalf("machine : %+v", host)
	}
	pg, ng := host.Services[0], host.Services[1]
	if pg.Name != "postgresql" || !pg.Running || !pg.Public || !pg.Behind || pg.Vulns != 1 || pg.Priority == 0 || pg.LocalOnly {
		t.Errorf("PostgreSQL : %+v", pg)
	}
	if ng.Name != "nginx" || !ng.LocalOnly || ng.VersionFrom != "path" || ng.Exe != "/opt/nginx-1.25.3/sbin/nginx" || ng.Vulns != 0 {
		t.Errorf("nginx : %+v", ng)
	}
	if s := *host.ServicesSummary; s != (ServicesSummary{Total: 2, Running: 2, Public: 1, Internet: 1, Behind: 1, Vulnerable: 1}) {
		t.Errorf("compte : %+v", s)
	}
	if pg.Reach != store.ReachInternet || ng.Reach != store.ReachLocal {
		t.Errorf("joignabilité : PostgreSQL %q, nginx %q", pg.Reach, ng.Reach)
	}
	body, err := json.Marshal(host)
	must(err)
	for _, k := range []string{`"services_summary":{"total":2,`, `"unknown_version":0`, `"running":true`, `"local_only":true`, `"version_from":"path"`, `"vulns":1`} {
		if !strings.Contains(string(body), k) {
			t.Errorf("%s absent : %s", k, body)
		}
	}
	// Une machine sans service n'a ni liste ni compte.
	for _, x := range sum.Targets {
		if x.ID != "db1/host" && (x.Services != nil || x.ServicesSummary != nil) {
			t.Errorf("%s : %+v", x.ID, x)
		}
	}

	// Sans adresse publique, la même machine n'a plus rien d'ouvert sur Internet : à vérifier,
	// comme sur la fiche du dashboard.
	must(e.st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1", Addresses: []string{"10.0.0.5"}}}, ""))
	sum, err = BuildSummary(ctx, e.st, "i", "v")
	must(err)
	for _, x := range sum.Targets {
		if x.ID != "db1/host" {
			continue
		}
		if pg := x.Services[0]; pg.Reach != store.ReachCheck || !pg.PublicUnsure {
			t.Errorf("PostgreSQL à vérifier : %+v", pg)
		}
		if s := *x.ServicesSummary; s.Public != 1 || s.Internet != 0 || s.ToCheck != 1 {
			t.Errorf("compte à vérifier : %+v", s)
		}
	}
}
