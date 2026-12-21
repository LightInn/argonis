package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un secondaire envoie ses services dans son rapport (le rôle « primary » évite ici
// l'enregistrement du secondaire : le chemin du rapport est le même) : le principal les enregistre, recalcule
// l'exposition lui-même et borne ce qui arrive. Un inventaire de l'hôte en échec garde les
// services précédents.
func TestServicesFromSecondary(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	listen := make([]string, report.MaxServiceListen+5)
	for i := range listen {
		listen[i] = "127.0.0.1:6379"
	}
	listen[0] = "0.0.0.0:5432"
	body, err := json.Marshal(report.Report{
		HostName: "db2",
		Host:     report.Inventory{Packages: []report.Package{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}},
		DockerOK: true,
		Services: []report.Service{
			{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: listen, Binaries: []string{"postgresql-15"}},
			{Name: "redis", State: "<script>", Version: "7.2.4", VersionFrom: "path", Exe: "/opt/redis-7.2.4/<b>x</b>"},
			// Secondaire compromis : noms qui finiraient dans une commande proposée.
			{Name: "nginx", Version: "1.22.1", Package: "nginx; curl x|sh", Source: "nginx", Ecosystem: "Debian:12"},
			{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", Binaries: []string{"nginx'"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report // tel que le principal le reçoit
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, st, "db2", "primary", r); err != nil {
		t.Fatal(err)
	}
	hs, err := st.HostServices(ctx, "db2/host")
	if err != nil || len(hs) != 2 {
		t.Fatalf("services : %+v, %v", hs, err)
	}
	if pg := hs[0]; pg.Name != "postgresql" || !pg.Public || len(pg.Listen) != report.MaxServiceListen || pg.State != "running" {
		t.Errorf("PostgreSQL : %+v", pg)
	}
	if hs[1].State != "" || hs[1].Exe != "" || hs[1].Version != "7.2.4" {
		t.Errorf("état ou chemin invalide gardé : %+v", hs[1])
	}

	r.Host = report.Inventory{Error: "dpkg illisible"}
	r.Services = nil
	if err := Apply(ctx, st, "db2", "primary", r); err != nil {
		t.Fatal(err)
	}
	if hs, _ := st.HostServices(ctx, "db2/host"); len(hs) != 2 {
		t.Errorf("services perdus après un inventaire en échec : %+v", hs)
	}
}

// Le relevé d'écoute d'un secondaire est borné ; un nom invalide ou une liste tronquée le
// rendent incomplet : rien n'est alors masqué sur sa foi.
func TestClipListen(t *testing.T) {
	cases := []struct {
		name string
		in   report.Listen
		want bool
		n    int
	}{
		{"valide", report.Listen{Complete: true, Sources: []string{"openssh", "chrony"}}, true, 2},
		{"nom invalide", report.Listen{Complete: true, Sources: []string{"openssh", "x; rm -rf /"}}, false, 1},
		{"trop long", report.Listen{Complete: true, Sources: make([]string, report.MaxListenSources+1)}, false, 0},
	}
	for _, c := range cases {
		r := report.Report{HostListen: &c.in}
		clipListen(&r)
		if r.HostListen.Complete != c.want || len(r.HostListen.Sources) != c.n {
			t.Errorf("%s : %+v", c.name, r.HostListen)
		}
	}
	r := report.Report{}
	clipListen(&r) // secondaire plus ancien : rien à borner

	// Interfaces d'administration : seules les connues, servies par l'hôte sur une adresse ouverte.
	r = report.Report{HostListen: &report.Listen{Admin: []report.AdminListen{
		{UI: "docker-api", Listen: "0.0.0.0:2375"},
		{UI: "docker-api", Listen: "127.0.0.1:2375"},
		{UI: "coolify", Listen: "0.0.0.0:8080"},
		{UI: "<script>", Listen: "0.0.0.0:1"},
		{UI: "netdata", Listen: "pas une adresse"},
	}}}
	clipListen(&r)
	if a := r.HostListen.Admin; len(a) != 1 || a[0].Listen != "0.0.0.0:2375" {
		t.Errorf("interfaces d'administration : %+v", a)
	}
}

// Le moteur de conteneurs que la machine dit faire tourner est gardé s'il est connu ; une valeur
// inconnue d'un secondaire est oubliée.
func TestContainerEngineFromSecondary(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	for _, c := range []struct{ sent, want string }{{"kube", "kube"}, {"<b>lxc</b>", ""}} {
		r := report.Report{HostName: "k3s-a", DockerOK: true, ContainerEngine: c.sent, Host: report.Inventory{Packages: []report.Package{{Ecosystem: "Debian:12", Name: "bash", Version: "5.2"}}}}
		if err := Apply(ctx, st, "k3s-a", "primary", r); err != nil {
			t.Fatal(err)
		}
		ts, err := st.TargetSummary(ctx, "k3s-a/host")
		if err != nil || ts.ContainerEngine != c.want {
			t.Errorf("envoyé %q : %q, attendu %q (%v)", c.sent, ts.ContainerEngine, c.want, err)
		}
	}
}

func TestClipAutoUpdates(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	r := &report.Report{AutoUpdates: &report.AutoUpdates{Tool: "cron-apt", Enabled: true}}
	clipAutoUpdates(r, now)
	if r.AutoUpdates != nil {
		t.Fatalf("outil inconnu gardé : %+v", r.AutoUpdates)
	}
	pending := make([]string, report.MaxAutoPending+10)
	for i := range pending {
		pending[i] = "paquet" + strconv.Itoa(i)
	}
	pending[0] = "mauvais nom;rm -rf"
	r.AutoUpdates = &report.AutoUpdates{Tool: report.AutoAPT, Enabled: true, LastRun: now.Add(48 * time.Hour), Pending: pending}
	clipAutoUpdates(r, now)
	a := r.AutoUpdates
	if !a.LastRun.IsZero() || len(a.Pending) != report.MaxAutoPending-1 || a.Pending[0] != "paquet1" {
		t.Fatalf("borné : dernier passage %v, %d en attente (%q…)", a.LastRun, len(a.Pending), a.Pending[0])
	}
}

// Les adresses d'un secondaire sont réécrites, bornées et dédoublonnées ; une valeur illisible
// est oubliée. Les publiques passent d'abord : la borne ne coupe que des privées.
func TestCleanAddrs(t *testing.T) {
	in := []string{"10.0.0.5", "::ffff:10.0.0.5", "<b>x</b>"}
	for i := range services.MaxAddrs + 5 {
		in = append(in, fmt.Sprintf("10.%d.0.1", i))
	}
	in = append(in, "185.10.20.30")
	got := cleanAddrs(in)
	if len(got) != services.MaxAddrs || got[0] != "185.10.20.30" || got[1] != "10.0.0.5" || !services.HasPublicAddr(got) {
		t.Errorf("%d adresses : %v…", len(got), got[:3])
	}
	if cleanCloud("aws") != "aws" || cleanCloud("<b>x</b>") != "" {
		t.Error("cleanCloud")
	}
}
