package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Un hôte, une image tierce (runner GitHub) et une application que vous développez :
// chaque faille corrigeable est rangée sous le geste qui la corrige.
func TestActions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:runner", []Pkg{
		{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"},
		{Ecosystem: "Debian:12", Name: "curl", Version: "7.88", Location: "var/lib/dpkg/status"},
	}, ""))
	must(t, st.ReplacePackages(ctx, "image:app", []Pkg{
		{Ecosystem: "Debian:12", Name: "zlib", Version: "1.2", Location: "var/lib/dpkg/status"},
		{Ecosystem: "npm", Name: "express", Version: "4.17.0", Location: "app/package-lock.json", Dep: "direct"},
		{Ecosystem: "npm", Name: "qs", Version: "6.5.0", Location: "app/package-lock.json", Dep: "indirect", Via: []string{"express"}},
		{Ecosystem: "npm", Name: "semver", Version: "5.0.0", Location: "app/package-lock.json", Dep: "indirect", Via: []string{"nodemon"}},
		{Ecosystem: "npm", Name: "npm-bundled", Version: "1.0.0", Location: "usr/local/lib/node_modules/npm/package.json", Dep: "system"},
	}, ""))
	must(t, st.ReplacePackages(ctx, "host:vps1", []Pkg{{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/host", Kind: "host", Name: "vps1", Source: "host:vps1"},
		{ID: "vps1/container:runner", Kind: "container", Name: "runner", Image: "ghcr.io/actions/runner:2.311.0", Source: "image:runner"},
		{ID: "vps1/container:app", Kind: "container", Name: "app", Image: "ghcr.io/moi/app:1", Source: "image:app", CoolifyGit: "moi/app", Project: "app"},
	}, ""))
	for _, v := range []Vuln{
		{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5},
		{ID: "DEBIAN-2", Severity: "MEDIUM", Score: 5},
		{ID: "DEBIAN-3", Severity: "LOW", Score: 3},
		{ID: "DEBIAN-Z", Severity: "HIGH", Score: 7.1},
		{ID: "GHSA-express-1", Severity: "HIGH", Score: 7.5},
		{ID: "GHSA-express-2", Severity: "MEDIUM", Score: 5.3},
		{ID: "GHSA-qs", Severity: "HIGH", Score: 7.5},
		{ID: "GHSA-semver", Severity: "MEDIUM", Score: 5.3},
		{ID: "GHSA-bundled", Severity: "LOW", Score: 3.1},
		{ID: "USN-sudo", Severity: "HIGH", Score: 7.8},
	} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}, {VulnID: "DEBIAN-2", Fixed: "3.0.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "curl", "7.88"}, []PkgVuln{{VulnID: "DEBIAN-3"}})) // pas de correctif
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "zlib", "1.2"}, []PkgVuln{{VulnID: "DEBIAN-Z", Fixed: "1.3"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "express", "4.17.0"}, []PkgVuln{{VulnID: "GHSA-express-1", Fixed: "4.19.2"}, {VulnID: "GHSA-express-2", Fixed: "4.20.0"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "qs", "6.5.0"}, []PkgVuln{{VulnID: "GHSA-qs", Fixed: "6.5.3"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "semver", "5.0.0"}, []PkgVuln{{VulnID: "GHSA-semver", Fixed: "5.7.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "npm-bundled", "1.0.0"}, []PkgVuln{{VulnID: "GHSA-bundled", Fixed: "1.1.0"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Ubuntu:24.04", "sudo", "1.9"}, []PkgVuln{{VulnID: "USN-sudo", Fixed: "1.9.1"}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	by := map[string]Action{}
	for _, a := range plan.Actions {
		by[a.Kind+" "+a.Title] = a
	}
	want := map[string]int{ // titre → failles corrigées
		"host Mettre à jour les paquets système de vps1":          1,
		"image Mettre à jour l'image ghcr.io/actions/runner":      2,
		"rebuild Reconstruire l'image d'app sur une base à jour":  2, // zlib + le npm fourni par l'image
		"dep Mettre à jour express 4.17.0 → 4.20.0":               2, // la plus haute version corrige les deux
		"deps Mettre à jour les dépendances npm indirectes d'app": 2,
	}
	for title, n := range want {
		a, ok := by[title]
		if !ok {
			t.Errorf("action manquante : %s (actions : %v)", title, keys(by))
			continue
		}
		if a.Fixes != n {
			t.Errorf("%s : %d failles corrigées, attendu %d", title, a.Fixes, n)
		}
	}
	if len(plan.Actions) != len(want) {
		t.Errorf("%d actions, attendu %d : %v", len(plan.Actions), len(want), keys(by))
	}
	img := by["image Mettre à jour l'image ghcr.io/actions/runner"]
	if img.Before != 3 || img.After != 1 || !img.UpTo || img.From != "2.311.0" {
		t.Errorf("image : avant %d, après %d, jusqu'à %v, tag %q", img.Before, img.After, img.UpTo, img.From)
	}
	deps := by["deps Mettre à jour les dépendances npm indirectes d'app"]
	if len(deps.Via) != 2 || deps.Command != "npm update && npm audit fix" {
		t.Errorf("dépendances indirectes : via %v, commande %q", deps.Via, deps.Command)
	}
	dep := by["dep Mettre à jour express 4.17.0 → 4.20.0"]
	if dep.Command != "npm install express@4.20.0" || !hasLink(dep.Links, "https://github.com/moi/app") {
		t.Errorf("dépendance directe : commande %q, liens %+v", dep.Command, dep.Links)
	}
	if plan.Waiting != 1 || plan.Fixable != 9 {
		t.Errorf("en attente %d (attendu 1), corrigeables %d (attendu 9)", plan.Waiting, plan.Fixable)
	}
	if host := by["host Mettre à jour les paquets système de vps1"]; host.Command != "sudo apt update && sudo apt upgrade -y" {
		t.Errorf("commande de l'hôte : %q", host.Command)
	}
	// Filtre par projet.
	p, err := st.Actions(ctx, "app", "")
	must(t, err)
	if len(p.Actions) != 3 {
		t.Errorf("projet app : %d actions, attendu 3", len(p.Actions))
	}
}

func keys(m map[string]Action) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRepoURL(t *testing.T) {
	for in, want := range map[string]string{
		"moi/app":                        "https://github.com/moi/app/tree/main",
		"https://gitlab.com/moi/app.git": "https://gitlab.com/moi/app",
		"git@github.com:moi/app.git":     "https://github.com/moi/app/tree/main",
		"":                               "",
	} {
		if got := RepoURL(in, "main"); got != want {
			t.Errorf("RepoURL(%q) = %q, attendu %q", in, got, want)
		}
	}
}

// Un k3s dans une instance Incus : un chart Helm tiers (PostgreSQL), une application
// maison sur Harbor déployée par Flux, et l'instance elle-même.
func TestActionsKubernetes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:pg", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(t, st.ReplacePackages(ctx, "image:shop", []Pkg{{Ecosystem: "npm", Name: "express", Version: "4.17.0", Location: "app/package-lock.json", Dep: "direct"}}, ""))
	must(t, st.ReplacePackages(ctx, "host:k3s", []Pkg{{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}}, ""))
	flux := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "shop", Workload: "Deployment/shop", Container: "web", Release: "shop"}
	pg := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Namespace: "db", Workload: "StatefulSet/pg", Chart: "postgresql", ChartVersion: "12.1.2", Release: "pg"}
	must(t, st.SyncTargets(ctx, "vps.k3s", []Target{
		{ID: "vps.k3s/host", Kind: "host", Name: "k3s", Source: "host:k3s", Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "k3s", IncusProject: "infra"}},
		{ID: "vps.k3s/container:db/pg", Kind: "container", Name: "db/pg", Image: "docker.io/bitnami/postgresql:16.1.0", Source: "image:pg", Project: "db", Deploy: pg},
		{ID: "vps.k3s/container:shop/shop", Kind: "container", Name: "shop/shop", Image: "harbor.exemple.org/shop/web:1.4.0", Source: "image:shop", Own: true, Project: "shop", Deploy: flux},
	}, ""))
	for _, v := range []Vuln{{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}, {ID: "GHSA-1", Severity: "HIGH", Score: 7.5}, {ID: "USN-1", Severity: "HIGH", Score: 7.8}} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"npm", "express", "4.17.0"}, []PkgVuln{{VulnID: "GHSA-1", Fixed: "4.19.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Ubuntu:24.04", "sudo", "1.9"}, []PkgVuln{{VulnID: "USN-1", Fixed: "1.9.1"}}))
	// Le dépôt GitOps : la version du chart et le tag de l'application maison.
	must(t, st.ReplaceBumps(ctx, "gitops", []Bump{
		{ID: "a", Repo: "gitops", File: "apps/db/release.yaml", Line: 12, Kind: "helm", Name: "oci://registry-1.docker.io/bitnamicharts/postgresql", Current: "12.1.2", Latest: "16.2.0", Link: "https://github.com/moi/gitops/blob/main/apps/db/release.yaml#L12"},
		{ID: "b", Repo: "gitops", File: "apps/shop/values.yaml", Line: 4, Kind: "image", Name: "harbor.exemple.org/shop/web", Current: "1.4.0", Latest: "1.5.0"},
	}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	by := map[string]Action{}
	for _, a := range plan.Actions {
		by[a.Kind] = a
	}
	chart := by[ActImage]
	if chart.Title != "Mettre à jour le chart Helm postgresql (release db/pg)" || chart.From != "12.1.2" || chart.To != "16.2.0" ||
		len(chart.Declared) != 1 || chart.Declared[0].Link == "" || !strings.Contains(chart.Command, "helm repo update && helm upgrade pg <dépôt>/postgresql -n db --reuse-values --version 16.2.0") {
		t.Errorf("chart : %+v", chart)
	}
	host := by[ActHost]
	if host.Command != incusTake("--project infra k3s")+" && incus exec --project infra k3s -- sh -c 'apt update && apt upgrade -y'" {
		t.Errorf("instance Incus : %q", host.Command)
	}
	dep := by[ActDep]
	if !strings.Contains(strings.Join(dep.Steps, " "), "monter son tag dans le dépôt GitOps") || !strings.Contains(strings.Join(dep.Steps, " "), "apps/shop/values.yaml ligne 4 (1.4.0 → 1.5.0)") {
		t.Errorf("application maison sous Flux : %v", dep.Steps)
	}
}

func TestNormImage(t *testing.T) {
	for in, want := range map[string]string{
		"nginx:1.25": "nginx", "docker.io/library/nginx": "nginx", "index.docker.io/library/nginx:latest": "nginx",
		"bitnami/redis:7": "bitnami/redis", "harbor.exemple.org:8443/app/web:1@sha256:abc": "harbor.exemple.org:8443/app/web",
	} {
		if got := NormImage(in); got != want {
			t.Errorf("NormImage(%q) = %q, attendu %q", in, got, want)
		}
	}
}

// Un redéploiement Coolify laisse l'ancien conteneur arrêté jusqu'au nettoyage, et un
// conteneur de build (buildkit) reste arrêté entre deux builds : ni l'un ni l'autre
// n'appelle d'action, leurs failles sont du bruit avec leur raison.
func TestActionsStoppedContainer(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:old", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.ReplacePackages(ctx, "image:new", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.2", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.ReplacePackages(ctx, "image:buildkit", []Pkg{{Ecosystem: "Alpine:v3.20", Name: "busybox", Version: "1.36"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:app-old", Kind: "container", Name: "app-old", Image: "app:1", Source: "image:old", CoolifyGit: "moi/app", Project: "app", State: "exited"},
		{ID: "vps1/container:app-new", Kind: "container", Name: "app-new", Image: "app:2", Source: "image:new", CoolifyGit: "moi/app", Project: "app", State: "running"},
		{ID: "vps1/container:buildkit", Kind: "container", Name: "buildkit", Image: "moby/buildkit:buildx-stable-1", Source: "image:buildkit", State: "created"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "ALPINE-1", Severity: "CRITICAL", Score: 9.8}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Alpine:v3.20", "busybox", "1.36"}, []PkgVuln{{VulnID: "ALPINE-1", Fixed: "1.37"}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 0 || plan.Open != 0 {
		t.Fatalf("conteneurs arrêtés : %d action(s), %d faille(s) ouvertes, attendu aucune : %+v", len(plan.Actions), plan.Open, plan.Actions)
	}
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	if len(fs) != 2 {
		t.Fatalf("%d constats, attendu 2 (le bruit n'est jamais supprimé)", len(fs))
	}
	for _, f := range fs {
		if f.Relevance != "unused" || len(f.Reasons) == 0 || f.Reasons[0].Code != "stopped" || f.Reasons[0].Basis != "detected" {
			t.Errorf("%s : pertinence %s, raisons %+v", f.TargetID, f.Relevance, f.Reasons)
		}
	}
}

func kernelFixture(t *testing.T, kernelPkgs []string, reboot bool) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:h1", []Pkg{
		{Ecosystem: "Ubuntu:24.04", Name: "linux", Version: "6.8.0-137.137", Location: "var/lib/dpkg/status"},
		{Ecosystem: "Ubuntu:24.04", Name: "linux", Version: "6.8.0-155.155", Location: "var/lib/dpkg/status"},
	}, ""))
	must(t, st.SyncTargets(ctx, "h1", []Target{
		{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running", KernelPkgs: kernelPkgs, RebootRequired: reboot},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "UBUNTU-CVE-1", Severity: "CRITICAL", Score: 9.8}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "UBUNTU-CVE-2", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Ubuntu:24.04", "linux", "6.8.0-137.137"}, []PkgVuln{{VulnID: "UBUNTU-CVE-1", Fixed: "6.8.0-149.149"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Ubuntu:24.04", "linux", "6.8.0-155.155"}, []PkgVuln{{VulnID: "UBUNTU-CVE-2"}}))
	return st
}

// Le noyau 155 tourne, le 137 est un reste : ses failles sont du bruit, plus d'action
// « apt upgrade » qui ne changerait rien.
func TestActionsOldKernelIsNoise(t *testing.T) {
	ctx := context.Background()
	st := kernelFixture(t, []string{"linux 6.8.0-155.155"}, false)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 0 || plan.Fixable != 0 {
		t.Fatalf("%d action(s), %d corrigeable(s), attendu aucune : %+v", len(plan.Actions), plan.Fixable, plan.Actions)
	}
	fs, err := st.Findings(ctx, FindingFilter{})
	must(t, err)
	if len(fs) != 2 {
		t.Fatalf("%d constats, attendu 2 (le bruit n'est jamais supprimé)", len(fs))
	}
	for _, f := range fs {
		switch f.Version {
		case "6.8.0-155.155":
			if f.Relevance != "relevant" {
				t.Errorf("noyau en cours : pertinence %s", f.Relevance)
			}
		case "6.8.0-137.137":
			if f.Relevance != "unused" || f.Reasons[0].Code != "kernel_not_booted" || f.Reasons[0].Basis != "detected" {
				t.Errorf("ancien noyau : %s %+v", f.Relevance, f.Reasons)
			}
		}
	}
}

// Le 155 est installé mais c'est encore le 137 qui tourne : le correctif attend un
// redémarrage, et l'action le dit au lieu de proposer un « upgrade » déjà fait.
func TestActionsRebootPending(t *testing.T) {
	ctx := context.Background()
	st := kernelFixture(t, []string{"linux 6.8.0-137.137"}, true)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].Kind != ActKernel {
		t.Fatalf("%+v", plan.Actions)
	}
	if len(plan.Kernels) != 1 || plan.Kernels[0].State != KernelReboot || plan.Kernels[0].Fixes != 1 {
		t.Fatalf("noyau : %+v", plan.Kernels)
	}
	a := plan.Actions[0]
	if !strings.Contains(strings.Join(a.Steps, " "), "Redémarrer") || a.Command != "sudo reboot" {
		t.Fatalf("étapes %q, commande %q", a.Steps, a.Command)
	}
}

// Sans relevé du noyau (hôte ancien, RPM…), rien n'est conclu : comportement inchangé.
func TestActionsKernelUnknownUnchanged(t *testing.T) {
	st := kernelFixture(t, nil, false)
	plan, err := st.Actions(context.Background(), "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].Command == "sudo reboot" {
		t.Fatalf("%+v", plan.Actions)
	}
}

// Un ancien noyau qui passe en bruit n'est pas une faille « traitée » : l'historique la
// garde ouverte (le bruit n'est jamais supprimé) et n'inscrit aucune résolution.
func TestHistoryKernelBecomingNoiseIsNotResolved(t *testing.T) {
	ctx := context.Background()
	st := kernelFixture(t, nil, false)
	must(t, st.RecordHistory(ctx))
	must(t, st.SyncTargets(ctx, "h1", []Target{
		{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running", KernelPkgs: []string{"linux 6.8.0-155.155"}},
	}, ""))
	must(t, st.RecordHistory(ctx))
	var n int
	must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_events WHERE kind IN ('fixed','removed','gone','withdrawn')`).Scan(&n))
	if n != 0 {
		t.Fatalf("%d résolution(s) inscrite(s) pour un simple changement de pertinence", n)
	}
}

// RecordHistory n'écrit que ce qui a changé : une analyse où rien ne bouge ne réécrit pas
// toute la table (30 000 lignes sur un parc moyen, à chaque analyse).
func TestRecordHistoryWritesOnlyTheDifference(t *testing.T) {
	ctx := context.Background()
	st := kernelFixture(t, []string{"linux 6.8.0-155.155"}, false)
	must(t, st.RecordHistory(ctx))
	_, err := st.db.ExecContext(ctx, `CREATE TABLE wc(op TEXT);
CREATE TRIGGER wc_i AFTER INSERT ON history_open BEGIN INSERT INTO wc VALUES ('insert'); END;
CREATE TRIGGER wc_u AFTER UPDATE ON history_open BEGIN INSERT INTO wc VALUES ('update'); END;
CREATE TRIGGER wc_d AFTER DELETE ON history_open BEGIN INSERT INTO wc VALUES ('delete'); END;`)
	must(t, err)
	count := func() (n int) {
		must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM wc`).Scan(&n))
		return n
	}
	must(t, st.RecordHistory(ctx))
	if n := count(); n != 0 {
		t.Fatalf("%d écriture(s) alors que rien n'a changé", n)
	}
	// Un constat change de pertinence (le noyau en cours change) : une seule ligne est mise à jour.
	must(t, st.SyncTargets(ctx, "h1", []Target{
		{ID: "h1/host", Kind: "host", Name: "h1", Source: "host:h1", State: "running", KernelPkgs: []string{"linux 6.8.0-137.137"}},
	}, ""))
	must(t, st.RecordHistory(ctx))
	if n := count(); n == 0 || n > 2 {
		t.Fatalf("%d écriture(s) pour un changement de pertinence sur 2 constats, attendu 1 ou 2", n)
	}
	var open int
	must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM history_open`).Scan(&open))
	if open != 2 {
		t.Fatalf("%d constats suivis, attendu 2", open)
	}
}

// Un conteneur LXC de Proxmox se met à jour depuis le nœud, par son numéro.
func TestUpgradeOnProxmox(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeProxmox, Manager: report.ManagerProxmox, Instance: "101"}
	step, cmd := upgradeOn(d, "pve1.web", "apt update && apt upgrade -y")
	if cmd != "pct exec 101 -- sh -c 'apt update && apt upgrade -y'" || !strings.Contains(step, "Proxmox") {
		t.Fatalf("%q / %q", step, cmd)
	}
	// Une apostrophe venue de l'invité ne sort pas du sh -c : le nœud n'exécute rien d'autre.
	_, cmd = upgradeOn(d, "pve1.web", "apt install --only-upgrade 'x'; reboot")
	if cmd != `pct exec 101 -- sh -c 'apt install --only-upgrade '\''x'\''; reboot'` {
		t.Fatalf("échappement : %q", cmd)
	}
}

// Deux gestes de même titre, sur deux machines, ne se départagent que par leur identifiant :
// l'ordre ne dépend plus de celui des cartes Go (QA 6 : il changeait d'un processus à l'autre).
func TestActionOrderTieBreak(t *testing.T) {
	p := Action{ID: "host|vps-2/host|openssh", Title: "Mettre à jour OpenSSH 9.2 sur arch", Priority: 40}
	q := p
	q.ID = "host|qa-host/host|openssh"
	as := []Action{p, q}
	slices.SortFunc(as, actionOrder)
	if as[0].ID != q.ID {
		t.Errorf("ordre : %s puis %s", as[0].ID, as[1].ID)
	}
	if actionOrder(p, q) != -actionOrder(q, p) || actionOrder(p, p) != 0 {
		t.Error("ordre non antisymétrique")
	}
}
