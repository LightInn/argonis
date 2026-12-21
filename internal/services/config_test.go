package services

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func root(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", "config", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func risks(c *report.ServiceConfig) []report.ConfigLine {
	if c == nil {
		return nil
	}
	return c.Risks
}

// Fichiers réels générés par l'image officielle postgres:18-alpine (voir SOURCES.md).
func TestPostgresOfficialImage(t *testing.T) {
	args := []string{"postgres", "-D", "/data"}
	c := ReadConfig(root(t, "pg-image-trust"), report.Service{Name: "postgresql", Version: "18.1"}, args)
	want := []report.ConfigLine{{Code: RiskTrustRemote, File: "/data/pg_hba.conf", Line: 130}}
	if c == nil || !reflect.DeepEqual(c.Risks, want) {
		t.Fatalf("trust : %+v", c)
	}
	if c.Listen == nil || *c.Listen != (report.ConfigLine{File: "/data/postgresql.conf", Line: 60}) {
		t.Errorf("listen_addresses : %+v", c.Listen)
	}
	if !reflect.DeepEqual(c.Files, []string{"/data/postgresql.conf", "/data/postgresql.auto.conf", "/data/pg_hba.conf"}) {
		t.Errorf("fichiers : %v", c.Files)
	}
	// Mot de passe exigé du réseau, trust réservé à la boucle locale : rien.
	if c := ReadConfig(root(t, "pg-image-scram"), report.Service{Name: "postgresql", Version: "18.1"}, args); len(risks(c)) != 0 {
		t.Errorf("scram : %+v", c.Risks)
	}
}

// Fichiers de Debian 12 et de MongoDB, par défaut puis ouverts (voir SOURCES.md), trouvés à leur
// place habituelle sans ligne de commande.
func TestDangerousSettings(t *testing.T) {
	cases := []struct {
		svc    report.Service
		listen report.ConfigLine
		open   []report.ConfigLine
	}{
		{
			report.Service{Name: "postgresql", Version: "15.4"},
			report.ConfigLine{File: "/etc/postgresql/15/main/postgresql.conf", Line: 11},
			[]report.ConfigLine{{Code: RiskTrustRemote, File: "/etc/postgresql/15/main/pg_hba.conf", Line: 17}, {Code: RiskTrustRemote, File: "/etc/postgresql/15/main/pg_hba.conf", Line: 18}},
		},
		{
			report.Service{Name: "redis"},
			report.ConfigLine{File: "/etc/redis/redis.conf", Line: 3},
			[]report.ConfigLine{{Code: RiskNoPassword, File: "/etc/redis/redis.conf", Line: 4}},
		},
		{
			report.Service{Name: "mongodb"},
			report.ConfigLine{File: "/etc/mongod.conf", Line: 21},
			[]report.ConfigLine{{Code: RiskNoAuth, File: "/etc/mongod.conf"}}, // security absent : ligne 0
		},
		{
			report.Service{Name: "mariadb"},
			report.ConfigLine{File: "/etc/mysql/mariadb.conf.d/50-server.cnf", Line: 27},
			[]report.ConfigLine{{Code: RiskSkipGrants, File: "/etc/mysql/mariadb.conf.d/50-server.cnf", Line: 28}},
		},
	}
	for _, c := range cases {
		safe := ReadConfig(root(t, "deb-safe"), c.svc, nil)
		if safe == nil || len(safe.Risks) != 0 {
			t.Errorf("%s par défaut : %+v", c.svc.Name, safe)
		}
		open := ReadConfig(root(t, "deb-open"), c.svc, nil)
		if open == nil || !reflect.DeepEqual(open.Risks, c.open) {
			t.Errorf("%s ouvert : %+v, attendu %+v", c.svc.Name, risks(open), c.open)
			continue
		}
		if c.svc.Name != "postgresql" && (open.Listen == nil || *open.Listen != c.listen) {
			t.Errorf("%s : écoute %+v, attendu %+v", c.svc.Name, open.Listen, c.listen)
		}
		// Aucune valeur ne sort : ni le faux mot de passe du client, ni une adresse.
		b, _ := json.Marshal(open)
		if strings.Contains(string(b), "not-a-real-secret") || strings.Contains(string(b), "0.0.0.0") {
			t.Errorf("%s : valeur copiée : %s", c.svc.Name, b)
		}
	}
	// Debian : listen_addresses commenté dans le fichier sûr, la valeur par défaut s'applique.
	if c := ReadConfig(root(t, "deb-safe"), report.Service{Name: "postgresql", Version: "15.4"}, nil); c.Listen != nil {
		t.Errorf("listen_addresses commenté : %+v", c.Listen)
	}
	// MariaDB : my.cnf suivi par ses liens symboliques, sous la racine.
	c := ReadConfig(root(t, "deb-safe"), report.Service{Name: "mariadb"}, nil)
	if c == nil || len(c.Files) < 3 || c.Files[0] != "/etc/mysql/my.cnf" {
		t.Errorf("fichiers MariaDB : %+v", c)
	}
}

// La ligne de commande compte aussi, et l'emporte sur le fichier ; ses valeurs ne sortent pas.
func TestConfigArgs(t *testing.T) {
	r := root(t, "deb-safe")
	if c := ReadConfig(r, report.Service{Name: "redis"}, []string{"redis-server", "--protected-mode", "no"}); !reflect.DeepEqual(risks(c), []report.ConfigLine{{Code: RiskNoPassword}}) {
		t.Errorf("--protected-mode no : %+v", c)
	}
	if c := ReadConfig(r, report.Service{Name: "redis"}, []string{"redis-server", "--protected-mode", "no", "--requirepass", "s3cret"}); len(risks(c)) != 0 {
		t.Errorf("--requirepass : %+v", c)
	} else if b, _ := json.Marshal(c); strings.Contains(string(b), "s3cret") {
		t.Errorf("secret copié : %s", b)
	}
	if c := ReadConfig(root(t, "deb-open"), report.Service{Name: "mongodb"}, []string{"mongod", "--auth", "--config", "/etc/mongod.conf"}); len(risks(c)) != 0 {
		t.Errorf("--auth : %+v", c)
	}
	if c := ReadConfig(r, report.Service{Name: "mysql"}, []string{"mysqld", "--skip-grant-tables"}); !reflect.DeepEqual(risks(c), []report.ConfigLine{{Code: RiskSkipGrants}}) {
		t.Errorf("--skip-grant-tables : %+v", c)
	}
	// Rien à lire : pas de configuration.
	if c := ReadConfig(t.TempDir(), report.Service{Name: "redis"}, nil); c != nil {
		t.Errorf("rien : %+v", c)
	}
	if c := ReadConfig(r, report.Service{Name: "nginx"}, nil); c != nil {
		t.Errorf("nginx : %+v", c)
	}
}

func TestTrustRemote(t *testing.T) {
	for l, want := range map[string]bool{
		"host all all all trust":                    true,
		"hostssl all all 192.168.1.0/24 trust":      true,
		"host all all 10.0.0.0 255.0.0.0 trust":     true,
		"host all all samenet trust":                true,
		"host all all db.example trust":             true,
		"host all all 127.0.0.1/32 trust":           false,
		"host all all ::1/128 trust":                false,
		"host all all 127.0.0.0/8 trust":            false,
		"host all all localhost trust":              false,
		"local all all trust":                       false,
		"host all all 0.0.0.0/0 scram-sha-256":      false,
		"host all all 0.0.0.0 0.0.0.0 md5":          false,
		"include_if_exists pg_hba.extra.conf":       false,
		`host "all" all 0.0.0.0/0 trust`:            true,
		"host all all 0.0.0.0/0 trust clientcert=1": true,
	} {
		if got := trustRemote(l); got != want {
			t.Errorf("%q : %v", l, got)
		}
	}
}

// Une configuration envoyée par un secondaire : seuls les emplacements sûrs et les risques
// propres au produit passent.
func TestCleanConfig(t *testing.T) {
	c := &report.ServiceConfig{
		Files:  []string{"/etc/redis/redis.conf", "/etc/x y", "relatif"},
		Listen: &report.ConfigLine{File: "/etc/redis/redis.conf", Line: 3},
		Risks: []report.ConfigLine{
			{Code: RiskNoPassword, File: "/etc/redis/redis.conf", Line: 4},
			{Code: RiskSkipGrants, File: "/etc/redis/redis.conf", Line: 5}, // pas un risque de Redis
			{Code: RiskNoPassword, File: "/etc/<b>", Line: 6},
			{Code: RiskNoPassword, Line: -1},
		},
	}
	got := CleanConfig("redis", c)
	want := &report.ServiceConfig{
		Files: []string{"/etc/redis/redis.conf"}, Listen: &report.ConfigLine{File: "/etc/redis/redis.conf", Line: 3},
		Risks: []report.ConfigLine{{Code: RiskNoPassword, File: "/etc/redis/redis.conf", Line: 4}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("nettoyé : %+v", got)
	}
	if CleanConfig("redis", &report.ServiceConfig{Files: []string{"x"}}) != nil {
		t.Error("vide : nil attendu")
	}
}

// Sous la racine d'une instance, un dossier lien absolu désigne un dossier de l'instance, et un
// lien qui remonte ne sort pas de la racine.
func TestConfigLinksStayInRoot(t *testing.T) {
	base := t.TempDir()
	inst := filepath.Join(base, "instance")
	write := func(p, s string) {
		must(t, os.MkdirAll(filepath.Dir(p), 0o755))
		must(t, os.WriteFile(p, []byte(s), 0o644))
	}
	// Dans l'instance : /etc/redis → /srv/redis (absolu), réglé sans protection.
	write(filepath.Join(inst, "srv/redis/redis.conf"), "bind 0.0.0.0\nprotected-mode no\n")
	must(t, os.MkdirAll(filepath.Join(inst, "etc"), 0o755))
	must(t, os.Symlink("/srv/redis", filepath.Join(inst, "etc/redis")))
	c := ReadConfig(inst, report.Service{Name: "redis"}, nil)
	if want := []report.ConfigLine{{Code: RiskNoPassword, File: "/etc/redis/redis.conf", Line: 2}}; c == nil || !reflect.DeepEqual(c.Risks, want) {
		t.Errorf("lien absolu dans l'instance : %+v", c)
	}
	// Hors de l'instance, un fichier que le lien qui remonte voudrait atteindre.
	write(filepath.Join(base, "dehors/redis.conf"), "protected-mode no\n")
	must(t, os.Remove(filepath.Join(inst, "etc/redis")))
	must(t, os.Symlink("../../dehors", filepath.Join(inst, "etc/redis")))
	if c := ReadConfig(inst, report.Service{Name: "redis"}, nil); c != nil {
		t.Errorf("sorti de la racine : %+v", c)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
