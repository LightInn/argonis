package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/intel"
)

// depsPlan : une application qui embarque log4j-core copié tel quel dans l'image (aucun
// manifeste, aucun lockfile), avec huit failles dont deux exploitées.
func depsPlan(t *testing.T) (*Store, Action) {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:factures", []Pkg{
		{Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1", Location: "app/lib/log4j-core-2.14.1.jar"},
	}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{
		{ID: "srv/container:factures-app", Kind: "container", Name: "factures-app", Image: "factures-app:latest", Source: "image:factures", Own: true, Built: true, PublicPorts: []string{"8080/tcp"}},
	}, ""))
	fixed := map[string]string{
		"GHSA-log-1": "2.15.0", "GHSA-log-2": "2.12.2, 2.16.0", "GHSA-log-3": "2.17.0", "GHSA-log-4": "2.17.1",
		"GHSA-log-5": "2.17.1", "GHSA-log-6": "2.25.4", "GHSA-log-7": "2.25.4", "GHSA-log-8": "2.17.1",
	}
	var pvs []PkgVuln
	for id, f := range fixed {
		must(t, st.UpsertVuln(ctx, Vuln{ID: id, Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-" + id}}))
		pvs = append(pvs, PkgVuln{VulnID: id, Fixed: f})
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"}, pvs))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-GHSA-log-1"}, {CVE: "CVE-GHSA-log-2"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.Kind == ActDeps })
	if i < 0 {
		t.Fatalf("geste de dépendances attendu : %+v", plan.Actions)
	}
	return st, plan.Actions[i]
}

// Le geste dit quel paquet monter à quelle version, et dans quel fichier ; sans manifeste ni
// lockfile, il ne parle pas de rafraîchir un lockfile.
func TestDepsGestureNamesPackages(t *testing.T) {
	_, a := depsPlan(t)
	if len(a.Packages) != 1 {
		t.Fatalf("un paquet attendu : %+v", a.Packages)
	}
	p := a.Packages[0]
	if p.To != "2.25.4" || p.Path() != "/app/lib/log4j-core-2.14.1.jar" || !p.Exploited || len(p.Vulns) != 8 {
		t.Errorf("paquet : %+v", p)
	}
	want := "À monter : log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar)."
	if len(a.Steps) == 0 || a.Steps[0] != want {
		t.Errorf("première étape : %q", a.Steps)
	}
	for _, s := range a.Steps {
		if strings.Contains(strings.ToLower(s), "rafraîchir") || s == noteIndirect {
			t.Errorf("sans manifeste, pas de lockfile à rafraîchir : %q", s)
		}
	}
	if a.Command != "" {
		t.Errorf("aucune commande sûre sans manifeste : %q", a.Command)
	}
}

// Avec un lockfile, les étapes le citent ; au-delà de trois paquets, « et N autres ».
func TestDepsGestureWithLockfile(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	var pkgs []Pkg
	for _, n := range []string{"qs", "semver", "minimist", "braces", "ws"} {
		pkgs = append(pkgs, Pkg{Ecosystem: "npm", Name: n, Version: "1.0.0", Location: "app/package-lock.json", Dep: "indirect", Via: []string{"express"}})
	}
	must(t, st.ReplacePackages(ctx, "image:app", pkgs, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:app", Kind: "container", Name: "app", Image: "ghcr.io/moi/app:1", Source: "image:app", CoolifyGit: "moi/app", Project: "app"},
	}, ""))
	for i, p := range pkgs {
		id := "GHSA-" + p.Name
		score := 9.0 - float64(i)
		must(t, st.UpsertVuln(ctx, Vuln{ID: id, Severity: "HIGH", Score: score}))
		must(t, st.SetPackageVulns(ctx, PkgKey{"npm", p.Name, "1.0.0"}, []PkgVuln{{VulnID: id, Fixed: "1.2.0"}}))
	}
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.Kind == ActDeps })
	if i < 0 {
		t.Fatalf("geste de dépendances attendu : %+v", plan.Actions)
	}
	a := plan.Actions[i]
	if want := "À monter : qs 1.0.0 → 1.2.0, semver 1.0.0 → 1.2.0, minimist 1.0.0 → 1.2.0 et 2 autres."; a.Steps[0] != want {
		t.Errorf("première étape : %q, attendu %q", a.Steps[0], want)
	}
	if !slices.Contains(a.Steps, "Sinon, rafraîchir le lockfile dans les limites des versions déclarées.") || a.Command == "" {
		t.Errorf("lockfile vu : l'étape et la commande restent : %q / %q", a.Steps, a.Command)
	}
	if p := a.Packages[0]; p.Where != "" {
		t.Errorf("paquet déclaré par un lockfile : aucun fichier à remplacer : %+v", p)
	}
}

func TestLockfile(t *testing.T) {
	for loc, want := range map[string]bool{
		"app/package-lock.json":              true,
		"srv/requirements-prod.txt":          true,
		"app/build.gradle.kts":               true,
		"app/go.mod":                         true,
		"app/node_modules/qs/package.json":   false,
		"app/lib/log4j-core-2.14.1.jar":      false,
		"usr/lib/python3/site-packages/x.py": false,
	} {
		if lockfile(loc) != want {
			t.Errorf("%s : %v attendu", loc, want)
		}
	}
}

// Relecture : un module Go lu dans le binaire d'une image construite ici a été compilé depuis le
// go.mod du projet, pas copié : le geste garde sa commande et ne nomme aucun fichier à remplacer.
func TestDepsGoBinaryIsNotCopied(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:api", []Pkg{{Ecosystem: "Go", Name: "golang.org/x/net", Version: "0.17.0", Location: "app/server"}}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{
		{ID: "srv/container:api", Kind: "container", Name: "api", Image: "api:latest", Source: "image:api", Own: true, Built: true},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GO-2024-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Go", "golang.org/x/net", "0.17.0"}, []PkgVuln{{VulnID: "GO-2024-1", Fixed: "0.23.0"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.Kind == ActDeps })
	if i < 0 {
		t.Fatalf("geste de dépendances attendu : %+v", plan.Actions)
	}
	a := plan.Actions[i]
	if a.Steps[0] != "À monter : golang.org/x/net 0.17.0 → 0.23.0." || a.Packages[0].Where != "" {
		t.Errorf("première étape : %q, paquet %+v", a.Steps[0], a.Packages[0])
	}
	if a.Command != "go get -u ./... && go mod tidy" || slices.ContainsFunc(a.Steps, func(s string) bool { return strings.Contains(s, "copiés tels quels") }) {
		t.Errorf("binaire Go : commande %q, étapes %q", a.Command, a.Steps)
	}
}

// Relecture : sans aucun emplacement ni rôle connu (secondaire ancien), rien ne prouve une copie :
// la marche du lockfile reste.
func TestDepsWithoutLocationKeepsLockfile(t *testing.T) {
	a := &Action{Kind: ActDeps, Ecosystem: ecoNpm, Packages: []ActionPackage{{Name: "qs", From: "1.0.0", To: "1.2.0"}}}
	steps, cmd := howTo(a, &actAcc{managers: map[string]bool{}}, nil)
	if cmd == "" || !slices.Contains(steps, "Rafraîchir le lockfile dans les limites des versions déclarées.") ||
		slices.ContainsFunc(steps, func(s string) bool { return strings.Contains(s, "copiés tels quels") }) {
		t.Errorf("sans emplacement : %q / %q", steps, cmd)
	}
}
