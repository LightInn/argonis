package store

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Le geste de migration suit le chemin de montée de l'éditeur, commence par une sauvegarde
// faisable et se vérifie par une commande qui tourne : Elasticsearch 7 passe par la dernière
// 8.19 avant la 9, se sauvegarde par un instantané, se vérifie par son API.
func TestMigrateSteps(t *testing.T) {
	noAuth := &report.ServiceConfig{Risks: []report.ConfigLine{{Code: services.RiskNoAuth, File: "/etc/elasticsearch/elasticsearch.yml"}}}
	cases := []struct {
		name     string
		h        HostService
		deploy   *report.Deploy
		has, not []string
		cmd      string // préfixe de la commande ("" : aucune)
		verify   string
	}{
		{
			name: "Elasticsearch 7.17 sans authentification",
			h:    HostService{Name: svcElastic, Label: "Elasticsearch", Version: "7.17.25", Branch: "7", Next: "9", Listen: []string{"0.0.0.0:9200"}, Config: noAuth},
			has: []string{
				"La branche 7 d'Elasticsearch", "la dernière 8.19, puis la branche 9 (la plus récente maintenue)",
				"PUT _snapshot/sauvegarde/avant-migration?wait_for_completion=true", "path.repo (/etc/elasticsearch/elasticsearch.yml",
				"avant la 9, réindexer", "Upgrade Assistant", "GET _migration/deprecations",
			},
			not:    []string{"de Elasticsearch", "la dernière 7.17", "c'est la commande", "(la commande)", "en http://"},
			verify: `curl -s http://127.0.0.1:9200/ | grep '"number"'`,
		},
		{
			name:   "Elasticsearch 7.10 protégé",
			h:      HostService{Name: svcElastic, Label: "Elasticsearch", Version: "7.10.2", Branch: "7", Next: "9", Listen: []string{"127.0.0.1:9201"}},
			has:    []string{"la dernière 7.17, puis la dernière 8.19, puis la branche 9", "la même commande en http:// au lieu de https://"},
			verify: `curl -sk -u elastic https://127.0.0.1:9201/ | grep '"number"'`,
		},
		{
			name:   "Elasticsearch 7 vers la 8",
			h:      HostService{Name: svcElastic, Label: "Elasticsearch", Version: "7.17.25", Branch: "7", Next: "8"},
			has:    []string{"sans en sauter : la branche 8 (la plus récente maintenue)"},
			not:    []string{"réindexer", "8.19"},
			verify: `curl -sk -u elastic https://127.0.0.1:9200/ | grep '"number"'`,
		},
		{
			name:   "OpenSearch 1",
			h:      HostService{Name: svcOpenSearch, Label: "OpenSearch", Version: "1.3.2", Branch: "1", Next: "3"},
			has:    []string{"La branche 1 d'OpenSearch", "la dernière 2.19, puis la branche 3", "avant la 3, réindexer", "/etc/opensearch/opensearch.yml"},
			not:    []string{"la dernière 1.3"},
			verify: `curl -sk -u admin https://127.0.0.1:9200/ | grep '"number"'`,
		},
		{
			name:   "MongoDB 5.0",
			h:      HostService{Name: svcMongoDB, Label: "MongoDB", Version: "5.0.20", Branch: "5.0", Next: "8.0"},
			has:    []string{"(5.0 → 6.0 → 7.0 → 8.0)", "featureCompatibilityVersion", "sauvegarde complète (mongodump) : c'est la commande"},
			cmd:    "sh -c 'umask 077 && mongodump ",
			verify: "mongosh --quiet --eval 'db.version()'",
		},
		{
			name:   "MySQL 5.7",
			h:      HostService{Name: svcMySQL, Label: "MySQL", Version: "5.7.44", Branch: "5.7", Next: "8.4"},
			has:    []string{"5.7 → 8.0 → 8.4", "une série LTS ne se saute pas", "mysql_upgrade n'est plus à lancer"},
			cmd:    "sh -c 'umask 077 && sudo mysqldump ",
			verify: "sudo mysql -NBe 'SELECT VERSION()'",
		},
		{
			name: "MySQL 8.0",
			h:    HostService{Name: svcMySQL, Label: "MySQL", Version: "8.0.40", Branch: "8.0", Next: "8.4"},
			has:  []string{"Passer à la branche 8.4 (la plus récente maintenue) ;"},
			not:  []string{"→"},
			cmd:  "sh -c 'umask 077 && sudo mysqldump ",
		},
		{
			name: "MariaDB 10.3",
			h:    HostService{Name: svcMariaDB, Label: "MariaDB", Version: "10.3.39", Branch: "10.3", Next: "11.4"},
			has:  []string{"Installer la branche 11.4", "mariadb-upgrade"},
			not:  []string{"mysql_upgrade"},
			cmd:  "sh -c 'umask 077 && sudo mysqldump ",
		},
		{
			name: "PostgreSQL 11",
			h:    HostService{Name: svcPostgreSQL, Label: "PostgreSQL", Version: "11.22", Branch: "11", Next: "17"},
			has:  []string{"La branche 11 de PostgreSQL", "sans branche intermédiaire", "pg_upgradecluster"},
			cmd:  "sh -c 'umask 077 && sudo -u postgres pg_dumpall ",
		},
		{
			// Dans une instance Incus, la sauvegarde se fait dans l'invité : pas de commande, et
			// l'étape ne parle pas d'une commande absente.
			name:   "PostgreSQL d'une instance",
			h:      HostService{Name: svcPostgreSQL, Label: "PostgreSQL", Version: "11.22", Branch: "11", Next: "17"},
			deploy: &report.Deploy{Runtime: report.RuntimeIncusHost},
			has:    []string{"Commencer par une sauvegarde complète (pg_dumpall), et la garder"},
			not:    []string{"commande)", "c'est la commande"},
		},
	}
	for _, c := range cases {
		h := c.h
		h.Package, h.Vendor, h.Ended, h.Known = h.Name, true, true, true
		a := Action{Deploy: c.deploy, Service: &ActionService{Name: h.Name, Migrate: true}}
		steps, cmd := migrateOrUnpackaged(&a, &h, nil)
		got := strings.Join(steps, " | ")
		for _, w := range c.has {
			if !strings.Contains(got, w) {
				t.Errorf("%s : %q absent de %s", c.name, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s : %q en trop dans %s", c.name, w, got)
			}
		}
		if (c.cmd == "") != (cmd == "") || !strings.HasPrefix(cmd, c.cmd) {
			t.Errorf("%s : commande %q, voulu %q…", c.name, cmd, c.cmd)
		}
		if c.verify != "" && a.Verify != c.verify {
			t.Errorf("%s : vérification %q, voulu %q", c.name, a.Verify, c.verify)
		}
	}
}

func TestOfLabel(t *testing.T) {
	for in, want := range map[string]string{"Elasticsearch": "d'Elasticsearch", "OpenSearch": "d'OpenSearch", "Apache httpd": "d'Apache httpd", "PostgreSQL": "de PostgreSQL", "k3s": "de k3s"} {
		if got := ofLabel(in); got != want {
			t.Errorf("%s : %q, voulu %q", in, got, want)
		}
	}
}

// L'adresse de vérification d'Elasticsearch : le port HTTP et non celui du transport, même trié
// après lui ; l'adresse écoutée quand elle est précise, la boucle locale sinon.
func TestSearchAddr(t *testing.T) {
	for _, c := range []struct {
		listen []string
		want   string
	}{
		{[]string{"0.0.0.0:9300", "192.168.1.5:9200"}, "192.168.1.5:9200"},
		{[]string{"127.0.0.1:9300", "[::]:9201"}, "127.0.0.1:9201"},
		{[]string{"0.0.0.0:9200", "0.0.0.0:9300"}, "127.0.0.1:9200"},
		{[]string{"[fd00::5]:9200"}, "[fd00::5]:9200"},
		{[]string{"127.0.0.1:9300"}, "127.0.0.1:9200"},
		{nil, "127.0.0.1:9200"},
	} {
		if got := searchAddr(&HostService{Listen: c.listen}); got != c.want {
			t.Errorf("%v : %q, voulu %q", c.listen, got, c.want)
		}
	}
}

// Une version illisible ne fait pas parcourir toutes les étapes connues.
func TestUpgradePathUnreadable(t *testing.T) {
	if p := upgradePath(upgradeStops[svcElastic], "inconnue", "9"); p != nil {
		t.Errorf("version illisible : %v", p)
	}
	if p := upgradePath(upgradeStops[svcElastic], "6.8.23", "9"); strings.Join(p, " ") != "7.17 8.19 9" {
		t.Errorf("6.8.23 → 9 : %v", p)
	}
}
