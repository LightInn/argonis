package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Elasticsearch 7 ouvert au réseau, sans xpack.security : « Fermer … », urgent, comme une base
// sans mot de passe ; sa branche finie fait un geste de migration. OpenSearch local et sans
// sécurité : « Protéger … », pas urgent.
func TestSearchEngines(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db3", []Pkg{
		{Ecosystem: "Debian:12", Name: "elasticsearch", Version: "7.17.9"},
		{Ecosystem: "Debian:12", Name: "opensearch", Version: "2.11.1"},
	}, ""))
	must(t, st.SyncTargets(ctx, "db3", []Target{
		{ID: "db3/host", Kind: KindHost, Name: "db3", Source: "host:db3"},
		{ID: "db3/container:logs", Kind: KindContainer, Name: "logs", Image: "docker.elastic.co/elasticsearch/elasticsearch:8.15.0", State: "running", PublicPorts: []string{"0.0.0.0:9200->9200/tcp"}},
	}, ""))
	yml := "/etc/elasticsearch/elasticsearch.yml"
	must(t, st.ReplaceServices(ctx, "db3/host", []report.Service{
		{
			Name: "elasticsearch", Version: "7.17.9", Package: "elasticsearch", Source: "elasticsearch", Ecosystem: "Debian:12", State: "running", Vendor: true,
			Listen: []string{"0.0.0.0:9200", "127.0.0.1:9300"}, Binaries: []string{"elasticsearch"},
			Config: &report.ServiceConfig{Files: []string{yml}, Listen: &report.ConfigLine{File: yml, Line: 9}, Risks: []report.ConfigLine{{Code: services.RiskNoAuth, File: yml}}},
		},
		{
			Name: "opensearch", Version: "2.11.1", Package: "opensearch", Source: "opensearch", Ecosystem: "Debian:12", State: "running", Vendor: true,
			Listen: []string{"127.0.0.1:9201"}, Binaries: []string{"opensearch"},
			Config: &report.ServiceConfig{Risks: []report.ConfigLine{{Code: services.RiskNoAuth, File: "/etc/opensearch/opensearch.yml", Line: 2}}},
		},
	}))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{
		"elasticsearch": {{Cycle: "7", EOL: time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC), Latest: "7.17.29"}, {Cycle: "8.19", Latest: "8.19.26"}},
		"opensearch":    {{Cycle: "2", Latest: "2.19.9"}},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	by := map[string]Action{}
	for _, a := range plan.Actions {
		by[a.Kind+"|"+a.Title] = a
	}
	open, ok := by[ActExpose+"|Fermer Elasticsearch à Internet sur db3 (port 9200 ouvert, sans authentification)"]
	if !ok || !open.Urgent || open.Priority != prioRiskOpen || open.Command != "" {
		t.Fatalf("Elasticsearch ouvert : %v", titles(plan.Actions))
	}
	steps := strings.Join(open.Steps, " | ")
	for _, w := range []string{"(réglé dans " + yml + ", ligne 9)", yml + ", réglage absent", "avant la version 8 la sécurité est coupée par défaut", "xpack.security.enabled: true", "http.host: 127.0.0.1 seul dans un cluster"} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent : %s", w, steps)
		}
	}
	if a, ok := by[ActHarden+"|Protéger OpenSearch sur db3 (sans authentification)"]; !ok || a.Urgent || a.Command != "" ||
		!strings.Contains(strings.Join(a.Steps, " "), "plugins.security.disabled") || !strings.Contains(a.Verify, "https://127.0.0.1:9201/") {
		t.Errorf("OpenSearch local : %v", titles(plan.Actions))
	}
	if a, ok := by[ActExpose+"|Fermer Elasticsearch à Internet sur logs (port 9200 publié)"]; !ok || !a.Urgent {
		t.Errorf("Elasticsearch en conteneur : %v", titles(plan.Actions))
	}
	migrate := false
	for _, a := range plan.Actions {
		if a.Kind == ActService && a.Service != nil && a.Service.Name == "elasticsearch" && a.Service.Migrate && a.Service.Ended {
			migrate = true
		}
	}
	if !migrate {
		t.Errorf("Elasticsearch 7, branche finie : %v", titles(plan.Actions))
	}
}
