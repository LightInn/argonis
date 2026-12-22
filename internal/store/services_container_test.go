package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

func TestProductOfImage(t *testing.T) {
	for img, want := range map[string]string{
		"postgres:16-alpine":                        "postgresql",
		"docker.io/library/postgres@sha256:abcd":    "postgresql",
		"postgis/postgis:16-3.4":                    "postgresql",
		"bitnami/postgresql:16":                     "postgresql",
		"mongo:7":                                   "mongodb",
		"mongodb/mongodb-community-server:7.0-ubi8": "mongodb",
		"redis:7.2":                                 "redis",
		"ghcr.io/valkey-io/valkey:8":                "valkey",
		"mysql/mysql-server:8.0":                    "mysql",
		"mariadb:11":                                "mariadb",
		"memcached:1.6-alpine":                      "memcached",
		"localhost:5000/redis":                      "redis",
		"nginx:stable-alpine":                       "",
		"ghcr.io/me/postgres-backup:1":              "",
	} {
		p, ok := services.ProductOfImage(img)
		if got := p.ID; !ok && want != "" || ok && got != want {
			t.Errorf("%s : %q, attendu %q", img, got, want)
		}
	}
}

// Bases en conteneur : un geste « Fermer » par conteneur qui publie son port sur une adresse
// ouverte, selon ce qui le gère (compose, Coolify et son relais), sans second geste « Réduire
// l'exposition » pour une faille exploitée sans correctif du même conteneur.
func TestContainerExposeGesture(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:redis", []Pkg{{Ecosystem: "Debian:12", Name: "libssl3", Version: "3.0.11-1"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{
			ID: "vps1/container:cache", Kind: KindContainer, Name: "shop-redis-1", Image: "redis:7.2", Source: "image:redis", State: "running", Own: true,
			PublicPorts: []string{"0.0.0.0:6379->6379/tcp", "[::]:6379->6379/tcp"}, Project: "shop",
			Deploy: &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCompose, ComposeProject: "shop", ComposeDir: "/srv/shop", Service: "redis"},
		},
		{ID: "vps1/container:local", Kind: KindContainer, Name: "pg-local", Image: "postgres:16", State: "running", PublicPorts: []string{"127.0.0.1:5432->5432/tcp"}},
		{ID: "vps1/container:old", Kind: KindContainer, Name: "mongo-old", Image: "mongo:5", State: "exited", PublicPorts: []string{"0.0.0.0:27017->27017/tcp"}},
		{ID: "vps1/container:web", Kind: KindContainer, Name: "web", Image: "nginx:1.27", State: "running", PublicPorts: []string{"0.0.0.0:443->443/tcp"}},
		// Base publiée par Coolify : le relais nginx « <uuid>-proxy » publie le port, pas elle.
		{
			ID: "vps1/container:k8s0", Kind: KindContainer, Name: "k8s0wgw", Image: "postgres:16-alpine", State: "running", CoolifyName: "postgresql-db",
			Deploy: &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCoolify},
		},
		{ID: "vps1/container:k8s0-proxy", Kind: KindContainer, Name: "k8s0wgw-proxy", Image: "nginx:stable-alpine", State: "running", PublicPorts: []string{"0.0.0.0:5433->5433/tcp"}},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "SSL-KEV", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-9"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "libssl3", "3.0.11-1"}, []PkgVuln{{VulnID: "SSL-KEV"}}))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var got []Action
	for _, a := range plan.Actions {
		if a.Kind == ActMitigate {
			t.Errorf("second geste pour la même cible : %s", a.Title)
		}
		if a.Kind == ActExpose {
			got = append(got, a)
		}
	}
	if len(got) != 2 {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	redis, pg := got[0], got[1]
	if redis.Title == "Fermer PostgreSQL à Internet sur k8s0wgw (port 5433 publié)" {
		redis, pg = pg, redis
	}
	if redis.Title != "Fermer Redis à Internet sur shop-redis-1 (port 6379 publié)" || !redis.Urgent || redis.Exploited != 1 || !redis.Corrects("SSL-KEV") || redis.Project != "shop" {
		t.Errorf("Redis : %+v", redis)
	}
	if redis.Verify != "docker port shop-redis-1" || redis.Command != "" {
		t.Errorf("Redis : vérification %q, commande %q", redis.Verify, redis.Command)
	}
	steps := strings.Join(redis.Steps, " | ")
	for _, w := range []string{
		"publie 0.0.0.0:6379->6379/tcp, [::]:6379->6379/tcp", "avant ufw", "/srv/shop", "« 127.0.0.1:6379:6379 »",
		"docker compose up -d redis", "DOCKER-USER -p tcp -m conntrack --ctorigdstport 6379",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent : %s", w, steps)
		}
	}
	if pg.Verify != "docker port k8s0wgw-proxy" || !strings.Contains(strings.Join(pg.Steps, " "), "par son relais k8s0wgw-proxy") ||
		!strings.Contains(strings.Join(pg.Steps, " "), "ouvrir la base postgresql-db, décocher « Make it publicly available »") {
		t.Errorf("PostgreSQL de Coolify : %+v", pg)
	}
	// Les alertes rangent la faille sous le même geste.
	key, err := st.GestureKeys(ctx)
	must(t, err)
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "vps1/container:cache"})
	must(t, err)
	if len(fs) != 1 || key(&fs[0]) != redis.ID {
		t.Errorf("geste de l'alerte : %v", fs)
	}
}

// Kubernetes : publié par un Service NodePort, pas par Docker ; une Ingress n'expose pas une base.
func TestContainerExposeKube(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	kube := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "data", Workload: "StatefulSet/pg"}
	must(t, st.SyncTargets(ctx, "k3s", []Target{
		{ID: "k3s/pod:pg-0", Kind: KindContainer, Name: "pg-0", Image: "bitnami/postgresql:16", State: "running", PublicPorts: []string{"0.0.0.0:30432->5432/tcp"}, Deploy: kube},
		{ID: "k3s/pod:redis-0", Kind: KindContainer, Name: "redis-0", Image: "redis:7", State: "running", PublicPorts: []string{"0.0.0.0:443->web (Ingress redis-ui)", "0.0.0.0:443->web (HTTPRoute redis-ui, Gateway web)", "0.0.0.0:80->web (IngressRoute redis-ui)"}, Deploy: kube},
	}, ""))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].Title != "Fermer PostgreSQL à Internet sur pg-0 (port 30432 publié)" {
		t.Fatalf("gestes : %v", titles(plan.Actions))
	}
	a := plan.Actions[0]
	steps := strings.Join(a.Steps, " | ")
	for _, w := range []string{"Service NodePort ou LoadBalancer", "kube-proxy", "en ClusterIP", "loadBalancerSourceRanges"} {
		if !strings.Contains(steps, w) {
			t.Errorf("%q absent : %s", w, steps)
		}
	}
	if strings.Contains(steps, "DOCKER-USER") || a.Verify != "kubectl -n data get svc -o wide" {
		t.Errorf("Kubernetes : %q, %s", a.Verify, steps)
	}
}

// Une publication sur une adresse privée (pont Docker, réseau local) n'ouvre pas la base à
// Internet : même règle que pour une base de l'hôte.
func TestOpenPublished(t *testing.T) {
	got := openPublished([]string{
		"0.0.0.0:5432->5432/tcp", "[::]:5432->5432/tcp", "203.0.113.7:6379->6379/tcp",
		"127.0.0.1:5433->5432/tcp", "172.17.0.1:15432->5432/tcp", "10.0.0.5:3306->3306/tcp", "[fd00::1]:6379->6379/tcp",
	})
	want := "0.0.0.0:5432->5432/tcp [::]:5432->5432/tcp 203.0.113.7:6379->6379/tcp"
	if strings.Join(got, " ") != want {
		t.Errorf("ouvertes : %v", got)
	}
}
