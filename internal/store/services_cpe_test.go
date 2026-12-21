package store

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// recorded lit une réponse réelle du NIST (internal/intel/testdata) par le vrai client.
func recorded(t *testing.T, file, product string) []intel.CPEVuln {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f, err := os.Open("../intel/testdata/" + file)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(w, z)
	}))
	defer srv.Close()
	vs, err := intel.NewNVD(srv.URL, "", "test").Product(context.Background(), product)
	if err != nil {
		t.Fatal(err)
	}
	return vs
}

// Une machine db2 : un Redis 7.0.11 installé à la main (sans paquet) qui écoute en public, un
// MongoDB 6.0.5 du dépôt de l'éditeur qui n'écoute qu'en local, un PostgreSQL 15.4 du PGDG
// dont une faille est déjà connue d'OSV par l'avis Debian, et un nginx de la distribution
// (OSV le couvre : pas de CPE).
func seedCPE(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db2", []Pkg{
		{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1.pgdg120+1"},
		{Ecosystem: "Debian:12", Name: "mongodb-org-server", Version: "6.0.5"},
		{Ecosystem: "Debian:12", Name: "nginx", Version: "1.22.1-9"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db2", []Target{{ID: "db2/host", Kind: KindHost, Name: "db2", Source: "host:db2"}}, ""))
	must(t, st.ReplaceServices(ctx, "db2/host", []report.Service{
		{Name: "redis", Version: "7.0.11", State: "running", Listen: []string{"0.0.0.0:6379"}},
		{
			Name: "mongodb", Version: "6.0.5", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12",
			State: "running", Listen: []string{"127.0.0.1:27017"}, Vendor: true, Binaries: []string{"mongodb-org-server"},
		},
		{
			Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12",
			State: "running", Listen: []string{"127.0.0.1:5432"}, Vendor: true, Binaries: []string{"postgresql-15", "postgresql-client-15"},
		},
		{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", State: "running", Binaries: []string{"nginx"}},
	}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CVE-2024-0985", Severity: "HIGH", Score: 8, CVEs: []string{"CVE-2024-0985"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "postgresql-15", "15.4-1.pgdg120+1"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2024-0985", Fixed: "15.6-0+deb12u1"}}))
	return st
}

func TestCPEWanted(t *testing.T) {
	ctx := context.Background()
	st := seedCPE(t)
	got, err := st.CPEWanted(ctx, time.Hour, time.Hour)
	must(t, err)
	// nginx vient de la distribution : OSV le couvre.
	if strings.Join(got, ",") != "mongodb:mongodb,postgresql:postgresql,redis:redis" {
		t.Fatalf("produits : %v", got)
	}
	must(t, st.ReplaceCPE(ctx, "redis:redis", nil))
	must(t, st.CPEError(ctx, "mongodb:mongodb", "HTTP 503"))
	got, err = st.CPEWanted(ctx, time.Hour, time.Hour)
	must(t, err)
	if strings.Join(got, ",") != "postgresql:postgresql" {
		t.Fatalf("lu ou en attente après un échec : %v", got)
	}
	got, err = st.CPEWanted(ctx, 0, 0)
	must(t, err)
	if len(got) != 3 {
		t.Fatalf("tout est à relire : %v", got)
	}
}

func TestCPEFindings(t *testing.T) {
	ctx := context.Background()
	st := seedCPE(t)
	must(t, st.ReplaceCPE(ctx, "redis:redis", recorded(t, "nvd-redis.json.gz", "redis:redis")))
	must(t, st.ReplaceCPE(ctx, "mongodb:mongodb", recorded(t, "nvd-mongodb.json.gz", "mongodb:mongodb")))
	must(t, st.ReplaceCPE(ctx, "postgresql:postgresql", recorded(t, "nvd-postgresql.json.gz", "postgresql:postgresql")))
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "db2/host"})
	must(t, err)
	byPkg := map[string][]Finding{}
	for _, f := range fs {
		byPkg[f.Package] = append(byPkg[f.Package], f)
	}
	// Les nombres sont ceux de internal/intel/testdata/want-*.json.
	if len(byPkg["redis"]) != 15 || len(byPkg["mongodb-org-server"]) != 27 {
		t.Fatalf("constats : redis %d, mongodb %d", len(byPkg["redis"]), len(byPkg["mongodb-org-server"]))
	}
	// CVE-2024-0985 est déjà relevée par l'avis Debian : pas deux fois.
	if n := len(byPkg["postgresql-15"]); n != 53 {
		t.Errorf("postgresql : %d constats (52 par CPE + 1 d'OSV)", n)
	}
	for _, f := range byPkg["postgresql-15"] {
		if f.Ecosystem == EcoNVD && f.VulnID == "CVE-2024-0985" {
			t.Error("CVE-2024-0985 en double")
		}
	}
	var r *Finding
	for i, f := range byPkg["redis"] {
		if f.VulnID == "CVE-2023-41053" {
			r = &byPkg["redis"][i]
		}
	}
	if r == nil || r.Fixed != "7.0.13" || r.Ecosystem != EcoNVD || r.Version != "7.0.11" || !r.Exposed || r.Summary == "" || r.Score == 0 {
		t.Fatalf("faille de Redis : %+v", r)
	}
	if !slices.ContainsFunc(r.Reasons, func(x relevance.Reason) bool { return x.Code == "server_version" }) {
		t.Errorf("raisons : %+v", r.Reasons)
	}
	loopback := 0
	for _, f := range byPkg["mongodb-org-server"] {
		if f.Exposed {
			t.Fatal("MongoDB n'écoute qu'en local : pas exposé")
		}
		if slices.ContainsFunc(f.Reasons, func(x relevance.Reason) bool { return x.Code == "service_loopback" }) {
			loopback++
		}
	}
	if loopback == 0 {
		t.Error("MongoDB n'écoute qu'en local : la pertinence ne le dit pas")
	}
	// PostgreSQL du PGDG local, mais son client est installé : les plages du produit couvrent
	// aussi libpq et les clients, l'écoute du serveur n'en dit rien.
	for _, f := range byPkg["postgresql-15"] {
		if slices.ContainsFunc(f.Reasons, func(x relevance.Reason) bool { return x.Code == "service_loopback" }) {
			t.Fatalf("%s : raison du serveur pour une source qui livre aussi le client", f.VulnID)
		}
	}
	// La fiche est consultable comme une autre.
	v, err := st.GetVuln(ctx, WholeFleet, "CVE-2023-41053")
	must(t, err)
	if v.Severity == "" || len(v.CVEs) != 1 || len(v.References) == 0 {
		t.Errorf("fiche : %+v", v)
	}
}

func TestCPEServiceAction(t *testing.T) {
	ctx := context.Background()
	st := seedCPE(t)
	must(t, st.ReplaceCPE(ctx, "redis:redis", recorded(t, "nvd-redis.json.gz", "redis:redis")))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var redis *Action
	for i, a := range plan.Actions {
		if a.Kind == ActService && a.Service != nil && a.Service.Name == "redis" {
			redis = &plan.Actions[i]
		}
		if a.Kind == ActHost && slices.Contains(a.Vulns, "CVE-2023-41053") {
			t.Errorf("les failles de Redis restent au geste de l'hôte : %+v", a)
		}
	}
	if redis == nil {
		t.Fatalf("pas de geste pour Redis : %+v", plan.Actions)
	}
	if redis.Fixes != 15 || redis.From != "7.0.11" || redis.To != "7.2.14" || redis.Command != "" {
		t.Errorf("geste : %q %d failles, %s → %s, commande %q", redis.Title, redis.Fixes, redis.From, redis.To, redis.Command)
	}
}

// Une fiche d'OSV de même identifiant n'est jamais remplacée par celle du NIST.
func TestCPEKeepsOSVSheet(t *testing.T) {
	ctx := context.Background()
	st := seedCPE(t)
	must(t, st.UpsertVuln(ctx, Vuln{ID: "CVE-2023-41053", Summary: "fiche OSV", Severity: "LOW", Score: 3, Raw: `{"id":"CVE-2023-41053"}`}))
	must(t, st.ReplaceCPE(ctx, "redis:redis", recorded(t, "nvd-redis.json.gz", "redis:redis")))
	v, err := st.GetVuln(ctx, WholeFleet, "CVE-2023-41053")
	must(t, err)
	if v.Summary != "fiche OSV" {
		t.Errorf("fiche remplacée : %+v", v)
	}
	// Le produit n'a plus de faille : ses fiches partent, pas celle d'OSV ni les autres.
	must(t, st.ReplaceCPE(ctx, "redis:redis", nil))
	must(t, st.PruneSources(ctx))
	if _, err := st.GetVuln(ctx, WholeFleet, "CVE-2023-45145"); err == nil {
		t.Error("fiche orpheline gardée")
	}
	if _, err := st.GetVuln(ctx, WholeFleet, "DEBIAN-CVE-2024-0985"); err != nil {
		t.Error("fiche d'OSV supprimée")
	}
}
