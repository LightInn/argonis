package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
)

// Une base ouverte sur Internet : un geste en tête, urgent, avec la commande qui la ferme et
// celle qui le vérifie. Une faille exploitée sans correctif de la même base s'y range, sans
// second geste « Réduire l'exposition ».
func TestExposeGesture(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:cache1", []Pkg{
		{Ecosystem: "Debian:12", Name: "redis", Version: "5:7.0.15-1"},
		{Ecosystem: "Debian:12", Name: "mariadb", Version: "1:10.11.6-0"},
	}, ""))
	must(t, st.SyncTargets(ctx, "cache1", []Target{{ID: "cache1/host", Kind: KindHost, Name: "cache1", Source: "host:cache1"}}, ""))
	must(t, st.ReplaceServices(ctx, "cache1/host", []report.Service{
		{Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:6379", "[::]:6379"}, Binaries: []string{"redis-server"}},
		{Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:3306"}, Binaries: []string{"mariadb-server"}},
	}))
	net := `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`
	must(t, st.UpsertVuln(ctx, Vuln{ID: "REDIS-KEV", Severity: "CRITICAL", Score: 9.8, Raw: net, CVEs: []string{"CVE-2026-7"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "redis", "5:7.0.15-1"}, []PkgVuln{{VulnID: "REDIS-KEV"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-7"}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 {
		t.Fatalf("gestes : %v (MariaDB n'écoute qu'en local ; pas de « Réduire l'exposition » en plus)", titles(plan.Actions))
	}
	a := plan.Actions[0]
	if a.Kind != ActExpose || a.Title != "Fermer Redis à Internet sur cache1 (port 6379 ouvert)" || !a.Urgent || a.Exploited != 1 || !a.Corrects("REDIS-KEV") {
		t.Errorf("geste : %+v", a)
	}
	if want := "printf '\\nbind 127.0.0.1 -::1\\n' | sudo tee -a /etc/redis/redis.conf && redis-cli CONFIG SET bind '127.0.0.1 -::1'"; a.Command != want {
		t.Errorf("commande :\n got %s\nwant %s", a.Command, want)
	}
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{"0.0.0.0:6379, [::]:6379", "ne voit pas le pare-feu", "sudo ufw allow from <IP> to any port 6379 proto tcp", "nc -zv <adresse publique> 6379"} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent des étapes : %s", w, steps)
		}
	}
	// Les alertes rangent la faille sous le même geste.
	key, err := st.GestureKeys(ctx)
	must(t, err)
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "cache1/host"})
	must(t, err)
	if len(fs) != 1 || key(&fs[0]) != a.ID {
		t.Errorf("geste de l'alerte : %v", fs)
	}

	// MariaDB ouverte à son tour ; instance Incus : pas de commande, à faire dans l'invité.
	must(t, st.ReplaceServices(ctx, "cache1/host", []report.Service{
		{Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:3306"}, Binaries: []string{"mariadb-server"}},
	}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	var maria Action
	for _, x := range plan.Actions {
		if x.Kind == ActExpose {
			maria = x
		}
	}
	if want := `printf '[mysqld]\nbind-address = 127.0.0.1\n' | sudo tee /etc/mysql/mariadb.conf.d/99-argonis-local.cnf && sudo systemctl restart mariadb`; maria.Command != want {
		t.Errorf("MariaDB :\n got %s\nwant %s", maria.Command, want)
	}
	must(t, st.SyncTargets(ctx, "cache1", []Target{{
		ID: "cache1/host", Kind: KindHost, Name: "cache1", Source: "host:cache1",
		Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "cache1"},
	}}, ""))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	for _, x := range plan.Actions {
		if x.Kind == ActExpose && (x.Command != "" || !strings.Contains(strings.Join(x.Steps, " "), "dans l'instance")) {
			t.Errorf("instance : %+v", x)
		}
	}
}

func titles(as []Action) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.Title
	}
	return out
}

// Unités et commandes selon la distribution.
func TestCloseCommands(t *testing.T) {
	mongoConf := &report.ServiceConfig{Listen: &report.ConfigLine{File: "/etc/mongod.conf", Line: 21}}
	cases := []struct {
		h    HostService
		want string
	}{
		{HostService{Name: "mongodb", Package: "mongodb-org-server", Ecosystem: "Ubuntu:22.04", Config: mongoConf}, `sudo sed -i -E 's/^([[:space:]]*)bindIp(All)?:.*/\1bindIp: 127.0.0.1/' /etc/mongod.conf && sudo systemctl restart mongod`},
		{HostService{Name: "postgresql", Package: "postgresql16-server", Ecosystem: "Red Hat:9", Vendor: true, Branch: "16"}, `sudo -u postgres psql -c "ALTER SYSTEM SET listen_addresses = 'localhost'" && sudo systemctl restart postgresql-16`},
		{HostService{Name: "mysql", Package: "mysql-server", Ecosystem: "Red Hat:9"}, `printf '[mysqld]\nbind-address = 127.0.0.1\nloose-mysqlx-bind-address = 127.0.0.1\n' | sudo tee /etc/my.cnf.d/99-argonis-local.cnf && sudo systemctl restart mysqld`},
		{HostService{Name: "memcached", Package: "memcached", Ecosystem: "Debian:12"}, `sudo sed -i -E 's/^-l .*/-l 127.0.0.1/' /etc/memcached.conf && sudo systemctl restart memcached`},
		{HostService{Name: "redis", Package: "redis", Ecosystem: "Red Hat:9"}, ""}, // fichier inconnu sans lecture de la configuration
		{HostService{Name: "redis", Exe: "/opt/redis/bin/redis-server"}, ""},       // sans paquet : unité inconnue
		// MongoDB dont l'écoute n'est pas réglée dans /etc/mongod.conf (--bind_ip_all, autre --config) :
		// le sed n'y changerait rien.
		{HostService{Name: "mongodb", Package: "mongodb-org-server", Ecosystem: "Ubuntu:22.04"}, ""},
		{HostService{Name: "mongodb", Package: "mongodb-org-server", Ecosystem: "Ubuntu:22.04", Config: &report.ServiceConfig{Listen: &report.ConfigLine{File: "/srv/mongo.yaml", Line: 3}}}, ""},
		// Redis 7 et Valkey : bind à chaud, sans redémarrage qui viderait un cache ; Redis 6 redémarre.
		{HostService{Name: "redis", Package: "redis-server", Ecosystem: "Debian:12", Version: "7.0.15", Listen: []string{"0.0.0.0:6380"}}, `printf '\nbind 127.0.0.1 -::1\n' | sudo tee -a /etc/redis/redis.conf && redis-cli -p 6380 CONFIG SET bind '127.0.0.1 -::1'`},
		// Redis 6 ne connaît pas « -::1 » (adresse facultative, Redis 7) : il ne redémarrerait pas.
		{HostService{Name: "redis", Package: "redis-server", Ecosystem: "Debian:11", Version: "6.0.16"}, `printf '\nbind 127.0.0.1\n' | sudo tee -a /etc/redis/redis.conf && sudo systemctl restart redis-server`},
	}
	for _, c := range cases {
		if got, _ := closeCommand(&c.h, nil, ""); got != c.want {
			t.Errorf("%s %s :\n got %s\nwant %s", c.h.Name, c.h.Ecosystem, got, c.want)
		}
	}
}
