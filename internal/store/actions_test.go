package store

import (
	"context"
	"testing"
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
		{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}, {ID: "DEBIAN-2", Severity: "MEDIUM", Score: 5},
		{ID: "DEBIAN-3", Severity: "LOW", Score: 3}, {ID: "DEBIAN-Z", Severity: "HIGH", Score: 7.1},
		{ID: "GHSA-express-1", Severity: "HIGH", Score: 7.5}, {ID: "GHSA-express-2", Severity: "MEDIUM", Score: 5.3},
		{ID: "GHSA-qs", Severity: "HIGH", Score: 7.5}, {ID: "GHSA-semver", Severity: "MEDIUM", Score: 5.3},
		{ID: "GHSA-bundled", Severity: "LOW", Score: 3.1}, {ID: "USN-sudo", Severity: "HIGH", Score: 7.8},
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
		"host Mettre à jour les paquets système de vps1":           1,
		"image Mettre à jour l'image ghcr.io/actions/runner":       2,
		"rebuild Reconstruire l'image de app sur une base à jour":  2, // zlib + le npm fourni par l'image
		"dep Mettre à jour express 4.17.0 → 4.20.0":                2, // la plus haute version corrige les deux
		"deps Mettre à jour les dépendances npm indirectes de app": 2,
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
	deps := by["deps Mettre à jour les dépendances npm indirectes de app"]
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
	if host := by["host Mettre à jour les paquets système de vps1"]; host.Command != "sudo apt update && sudo apt upgrade" {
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
