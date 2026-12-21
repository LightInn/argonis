package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

func TestAdminOfImage(t *testing.T) {
	for _, c := range []struct{ image, port, want string }{
		{"ghcr.io/coollabsio/coolify:4.0.0-beta.400", "8080", "coolify"},
		{"ghcr.io/coollabsio/coolify:4.0.0-beta.400", "6001", ""},
		{"traefik:v3.1", "8080", "traefik"},
		{"traefik:v3.1", "443", ""},
		{"portainer/portainer-ce:2.21.0", "9443", "portainer"},
		{"portainer/portainer-ce:2.21.0", "8000", ""}, // tunnel des agents Edge, pas l'interface
		{"docker.io/library/adminer@sha256:abcd", "8080", "adminer"},
		{"dpage/pgadmin4:8", "80", "pgadmin"},
		{"registry:2", "5000", "registry"},
		{"tecnativa/docker-socket-proxy:0.2", "2375", "docker-socket-proxy"},
		{"docker:27-dind", "2375", "docker-api"},
		{"quay.io/coreos/etcd:v3.5.15", "2379", "etcd"},
		{"nginx:1.27", "8080", ""},
	} {
		ui, ok := services.AdminOfImage(c.image, c.port)
		if ui.ID != c.want || ok != (c.want != "") {
			t.Errorf("%s:%s : %q, attendu %q", c.image, c.port, ui.ID, c.want)
		}
	}
	// Critiques (sans authentification par défaut) : l'API Docker seule. Le relais du socket
	// refuse POST par défaut, etcd de kubeadm exige un certificat client.
	for _, id := range []string{"docker-socket-proxy", "etcd"} {
		if ui, _ := services.AdminByID(id); ui.Critical {
			t.Errorf("%s critique", id)
		}
	}
	traefik, _ := services.AdminByID("traefik")
	for _, c := range []struct {
		cmd  []string
		want bool
	}{
		{[]string{"traefik", "--api.insecure=true"}, true},
		{[]string{"--api.insecure"}, true},
		{coolifyProxyCmd, false},
		{nil, false}, // commande inconnue : rien n'est conclu
	} {
		if got := traefik.Served(c.cmd, nil); got != c.want {
			t.Errorf("Traefik %v : %v", c.cmd, got)
		}
	}
}

// coolifyProxyCmd : la commande du proxy Traefik que Coolify pose en production : 8080 publié,
// mais --api.insecure=false, l'entrée 8080 n'existe pas.
var coolifyProxyCmd = []string{"traefik", "--ping=true", "--ping.entrypoint=http", "--api.dashboard=true", "--api.insecure=false", "--entrypoints.http.address=:80", "--entrypoints.https.address=:443", "--providers.docker=true"}

// adminSeed : srv-a, adresse publique, fait tourner Coolify (tableau de bord sur 8000, proxy
// Traefik avec son tableau de bord ouvert sur 8080 par --api.insecure=true), un Adminer de
// compose, un Portainer publié en local seulement ; srv-b n'a que des adresses privées et fait
// aussi tourner Coolify, avec le proxy de production (sans --api.insecure).
func adminSeed(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.SyncTargets(ctx, "srv-a", []Target{
		{ID: "srv-a/host", Kind: KindHost, Name: "srv-a", Source: "host:srv-a", Addresses: []string{"203.0.113.10", "10.0.0.2"}},
		{
			ID: "srv-a/container:coolify", Kind: KindContainer, Name: "coolify", Image: "ghcr.io/coollabsio/coolify:4.0.0-beta.400", State: "running",
			PublicPorts: []string{"0.0.0.0:8000->8080/tcp", "[::]:8000->8080/tcp", "0.0.0.0:6001->6001/tcp", "0.0.0.0:6002->6002/tcp"},
		},
		{
			ID: "srv-a/container:proxy", Kind: KindContainer, Name: "coolify-proxy", Image: "traefik:v3.1", State: "running",
			PublicPorts: []string{"0.0.0.0:80->80/tcp", "0.0.0.0:443->443/tcp", "0.0.0.0:8080->8080/tcp"},
			Command:     []string{"traefik", "--api.dashboard=true", "--api.insecure=true", "--entrypoints.http.address=:80"},
		},
		{
			ID: "srv-a/container:adminer", Kind: KindContainer, Name: "tools-adminer-1", Image: "adminer:4", State: "running", Project: "tools",
			PublicPorts: []string{"0.0.0.0:8081->8080/tcp"},
			Deploy:      &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCompose, ComposeProject: "tools", ComposeDir: "/srv/tools", Service: "adminer"},
		},
		{ID: "srv-a/container:portainer", Kind: KindContainer, Name: "portainer", Image: "portainer/portainer-ce:2.21.0", State: "running", PublicPorts: []string{"127.0.0.1:9443->9443/tcp"}},
	}, ""))
	must(t, st.SyncTargets(ctx, "srv-b", []Target{
		{ID: "srv-b/host", Kind: KindHost, Name: "srv-b", Source: "host:srv-b", Addresses: []string{"10.0.0.7", "fd42::7"}},
		{ID: "srv-b/container:coolify", Kind: KindContainer, Name: "coolify", Image: "ghcr.io/coollabsio/coolify:4", State: "running", PublicPorts: []string{"0.0.0.0:8000->8080/tcp"}},
		{
			ID: "srv-b/container:proxy", Kind: KindContainer, Name: "coolify-proxy", Image: "traefik:v3.1", State: "running",
			PublicPorts: []string{"0.0.0.0:80->80/tcp", "0.0.0.0:443->443/tcp", "0.0.0.0:8080->8080/tcp"}, Command: coolifyProxyCmd,
		},
	}, ""))
	return st
}

// adminGestures : les gestes « expose » du plan, par cible.
func adminGestures(t *testing.T, st *Store) map[string]Action {
	t.Helper()
	plan, err := st.Actions(context.Background(), "", "")
	must(t, err)
	out := map[string]Action{}
	for _, a := range plan.Actions {
		if a.Kind == ActExpose {
			out[a.Targets[0].ID] = a
		}
	}
	return out
}

// Une interface d'administration publiée sur une adresse ouverte : geste urgent « Fermer à
// Internet », comme une base ouverte, qui dit comment la fermer selon ce qui la gère. Sur une
// machine sans adresse publique : « Vérifier ». Publiée en local : rien.
func TestAdminUIOpen(t *testing.T) {
	st := adminSeed(t)
	g := adminGestures(t, st)

	c, ok := g["srv-a/container:coolify"]
	if !ok || !c.Urgent || c.ToCheck || c.Priority < prioExposed || c.Service == nil || !c.Service.Admin || c.Service.Reach != ReachInternet {
		t.Fatalf("Coolify : %+v", c)
	}
	if want := "Fermer à Internet l'interface d'administration Coolify sur coolify (port 8000 publié)"; c.Title != want {
		t.Errorf("titre : %q", c.Title)
	}
	steps := strings.Join(c.Steps, " | ")
	for _, w := range []string{
		"0.0.0.0:8000->8080/tcp", "HTTP en clair", "« ufw deny 8000 » ne le ferme pas", "Instance's Domain", coolifyCustom, "ports: !override []", "127.0.0.1:8000:8080", "--force-recreate",
		"« LATEST_IMAGE=4.0.0-beta.400 »", "docker-compose.postgres-upgrade.yml",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("Coolify : %q absent : %s", w, steps)
		}
	}
	if strings.Contains(steps, "6001->6001") || c.Verify != "docker port coolify" {
		t.Errorf("Coolify : seul le port de l'interface est nommé, vérification %q : %s", c.Verify, steps)
	}

	p, ok := g["srv-a/container:proxy"]
	if !ok || !p.Urgent || !strings.Contains(p.Title, "Traefik") || !strings.Contains(p.Title, "port 8080 publié") {
		t.Fatalf("Traefik : %+v", p)
	}
	if steps := strings.Join(p.Steps, " | "); !strings.Contains(steps, "--api.insecure=true") || !strings.Contains(steps, "onglet Proxy") {
		t.Errorf("Traefik de Coolify : %s", steps)
	}

	a, ok := g["srv-a/container:adminer"]
	if !ok || a.Project != "tools" {
		t.Fatalf("Adminer : %+v", a)
	}
	if steps := strings.Join(a.Steps, " | "); !strings.Contains(steps, "« 127.0.0.1:8081:8080 »") || !strings.Contains(steps, "docker compose up -d adminer") {
		t.Errorf("Adminer : %s", steps)
	}

	if x, ok := g["srv-a/container:portainer"]; ok {
		t.Errorf("Portainer publié en local : %s", x.Title)
	}
	// Le proxy de Coolify en production : 8080 publié sans --api.insecure, rien n'y répond.
	if x, ok := g["srv-b/container:proxy"]; ok {
		t.Errorf("Traefik sans --api.insecure : %s", x.Title)
	}
	b, ok := g["srv-b/container:coolify"]
	if !ok || !b.ToCheck || b.Urgent || b.Priority >= 70 || !strings.HasPrefix(b.Title, "Vérifier si Coolify (interface d'administration)") || b.Service.Reach != ReachCheck {
		t.Errorf("Coolify sans adresse publique : %+v", b)
	}
}

// Un programme de l'hôte qui sert une interface critique (API Docker sans TLS) : geste en tête
// du plan, « sans authentification », commande de vérification par ss. La décision « pas
// exposée » le tient, et tombe quand une autre interface s'ouvre.
func TestAdminUIHost(t *testing.T) {
	ctx := context.Background()
	st := adminSeed(t)
	must(t, st.ReplaceHostListen(ctx, "srv-a/host", &report.Listen{Complete: true, Admin: []report.AdminListen{{UI: services.AdminDockerAPI, Listen: "0.0.0.0:2375"}}}))
	h, ok := adminGestures(t, st)["srv-a/host"]
	if !ok || !h.Urgent || h.Priority < prioRiskOpen || h.Service == nil || len(h.Service.Risks) == 0 || h.Project != "srv-a" {
		t.Fatalf("API Docker : %+v", h)
	}
	if want := "Fermer à Internet l'interface d'administration API Docker sur srv-a (sans authentification, port 2375 ouvert)"; h.Title != want {
		t.Errorf("titre : %q", h.Title)
	}
	if h.Verify != "ss -ltn 'sport = :2375'" || !strings.Contains(strings.Join(h.Steps, " | "), "daemon.json") {
		t.Errorf("API Docker : %q %v", h.Verify, h.Steps)
	}

	if _, err := st.SetActionDecision(ctx, h.ID, StatusFalsePositive, "port filtré par le pare-feu de l'hébergeur", time.Time{}); err != nil {
		t.Fatal(err)
	}
	h = adminGestures(t, st)["srv-a/host"]
	if !h.Decided() || h.Urgent {
		t.Fatalf("décision « pas exposée » sans effet : %+v", h)
	}
	must(t, st.ReplaceHostListen(ctx, "srv-a/host", &report.Listen{Complete: true, Admin: []report.AdminListen{
		{UI: services.AdminDockerAPI, Listen: "0.0.0.0:2375"}, {UI: "netdata", Listen: "0.0.0.0:19999"},
	}}))
	g := adminGestures(t, st)
	if h = g["srv-a/host"]; h.Decided() || !h.Urgent {
		t.Errorf("nouvelle interface ouverte, la décision tient encore : %+v", h.Decision)
	}
}

// La décision « pas exposée » posée sur le conteneur tient son geste.
func TestAdminUINotExposed(t *testing.T) {
	ctx := context.Background()
	st := adminSeed(t)
	must(t, st.SetExposureDecision(ctx, "srv-a/container:coolify", false, "pare-feu de l'hébergeur devant le port 8000"))
	if c := adminGestures(t, st)["srv-a/container:coolify"]; !c.Decided() || c.Urgent {
		t.Fatalf("geste : %+v", c)
	}
}

// Le relevé d'écoute ne retient que les interfaces connues, servies sur une adresse ouverte.
func TestAdminListens(t *testing.T) {
	ls := []services.Listener{
		{Addr: "0.0.0.0:2375", Owners: []services.Owner{{Exe: "/usr/bin/dockerd"}}},
		{Addr: "127.0.0.1:2376", Owners: []services.Owner{{Exe: "/usr/bin/dockerd"}}},
		{Addr: "10.0.0.2:19999", Owners: []services.Owner{{Exe: "/usr/sbin/netdata"}}}, // adresse privée
		{Addr: "[::]:3000", Owners: []services.Owner{{Exe: "/usr/share/grafana/bin/grafana"}}},
		{Addr: "0.0.0.0:22", Owners: []services.Owner{{Exe: "/usr/sbin/sshd"}}},
		{Addr: "udp/0.0.0.0:2375", Owners: []services.Owner{{Exe: "/usr/bin/dockerd"}}},
	}
	got := services.AdminListens(ls)
	want := []report.AdminListen{{UI: "docker-api", Listen: "0.0.0.0:2375"}, {UI: "grafana", Listen: "[::]:3000"}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("relevé : %+v", got)
	}
	for _, x := range []report.AdminListen{{UI: "coolify", Listen: "0.0.0.0:8080"}, {UI: "docker-api", Listen: "127.0.0.1:2375"}, {UI: "docker-api", Listen: "0.0.0.0:22"}, {UI: "inconnue", Listen: "0.0.0.0:1"}} {
		if services.ValidAdminListen(x) {
			t.Errorf("reçu d'un secondaire, accepté : %+v", x)
		}
	}
}
