package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Un serveur sans paquet : version inconnue, le geste le dit ; version lue, il dit d'où.
func TestUnpackagedServiceActions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "app1", []Target{{ID: "app1/host", Kind: KindHost, Name: "app1", Source: "host:app1"}}, ""))
	must(t, st.ReplaceServices(ctx, "app1/host", []report.Service{
		{Name: "redis", State: "running", Exe: "/usr/local/bin/redis-server", Listen: []string{"127.0.0.1:6379"}},
		{Name: "mongodb", Version: "5.0.20", VersionFrom: "path", State: "running", Exe: "/opt/mongodb-linux-x86_64-5.0.20/bin/mongod"},
		{Name: "nginx", Version: "1.25.3", VersionFrom: "binary", State: "running", Exe: "/usr/local/sbin/nginx"},
	}))
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{
		"mongodb": {{Cycle: "5.0", EOL: time.Date(2024, 10, 31, 0, 0, 0, 0, time.UTC), Latest: "5.0.29"}},
		"nginx":   {{Cycle: "1.25", Ended: true, Latest: "1.25.5"}, {Cycle: "1.26", Latest: "1.26.2"}},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	got := map[string]Action{}
	for _, a := range plan.Actions {
		if a.Kind == ActService {
			got[a.Service.Name] = a
		}
	}
	redis, ok := got["redis"]
	if !ok || redis.Title != "Vérifier Redis sur app1 (installé hors paquets, version inconnue)" || redis.Command != "" || !redis.Service.Unpackaged {
		t.Fatalf("Redis : %+v", redis)
	}
	if steps := strings.Join(redis.Steps, " | "); !strings.Contains(steps, "/usr/local/bin/redis-server") || !strings.Contains(steps, "redis-server --version") {
		t.Errorf("étapes : %s", steps)
	}
	mongo := got["mongodb"]
	if !mongo.Service.Migrate || !strings.HasPrefix(mongo.Title, "Migrer MongoDB 5.0") || !strings.HasPrefix(mongo.Command, "sh -c 'umask 077 && mongodump ") || !mongo.Urgent {
		t.Errorf("MongoDB : %+v", mongo)
	}
	if steps := strings.Join(mongo.Steps, " | "); !strings.Contains(steps, "lue dans le chemin du binaire") || !strings.Contains(steps, "mongodump") {
		t.Errorf("étapes : %s", steps)
	}
	nginx := got["nginx"]
	if nginx.Service.VersionFrom != "binary" || !strings.Contains(strings.Join(nginx.Steps, " "), "lue dans le binaire") {
		t.Errorf("nginx : %+v", nginx)
	}
	// Arrêté (ou état inconnu), un serveur sans version n'appelle rien : il ne tourne pas.
	must(t, st.ReplaceServices(ctx, "app1/host", []report.Service{{Name: "redis", State: "stopped"}}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 0 {
		t.Errorf("gestes : %+v", plan.Actions)
	}
}

// Un tour où seuls le binaire ou l'origine de la version changent réécrit le service.
func TestUnpackagedServiceRewritten(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "app1", []Target{{ID: "app1/host", Kind: KindHost, Name: "app1", Source: "host:app1"}}, ""))
	svc := report.Service{Name: "nginx", Version: "1.25.3", VersionFrom: "binary", State: "running", Exe: "/usr/local/sbin/nginx"}
	must(t, st.ReplaceServices(ctx, "app1/host", []report.Service{svc}))
	svc.VersionFrom, svc.Exe = "path", "/opt/nginx-1.25.3/sbin/nginx"
	must(t, st.ReplaceServices(ctx, "app1/host", []report.Service{svc}))
	hs, err := st.HostServices(ctx, "app1/host")
	must(t, err)
	if len(hs) != 1 || hs[0].Exe != svc.Exe || hs[0].VersionFrom != "path" {
		t.Errorf("service : %+v", hs)
	}
}
