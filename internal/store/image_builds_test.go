package store

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// sharedCluster : un cluster partagé par deux équipes, trois images qu'elles construisent sur une
// Alpine finie. paiement-api porte son étiquette de source (dépôt non connecté), catalogue-web
// aussi (dépôt connecté, son Dockerfile a une ligne FROM à monter), paiement-worker n'en a pas.
func sharedCluster(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	apk := "lib/apk/db/installed"
	pod := func(ns, name, image, src string) Target {
		return Target{
			ID: "prod/container:" + ns + "/" + name, Kind: KindContainer, Name: ns + "/" + name, Image: image, ImageDigest: "sha256:" + name,
			Source: src, State: "running", Own: true, Project: ns,
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Cluster: "prod", Namespace: ns, Workload: "Deployment/" + name, Container: name},
		}
	}
	targets := []Target{
		pod("paiement-api", "api", "registry.exemple.fr/paiement/api:1.4", "image:api"),
		pod("paiement-jobs", "worker", "registry.exemple.fr/paiement/worker:2", "image:worker"),
		pod("catalogue-web", "web", "registry.exemple.fr/catalogue/web:3", "image:web"),
	}
	for _, tg := range targets {
		must(t, st.ReplacePackages(ctx, tg.Source, []Pkg{{Ecosystem: "Alpine:v3.20", Name: "musl", Version: "1.2.5-r0", Location: apk}}, ""))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Alpine:v3.20", "musl", "1.2.5-r0"}, []PkgVuln{{VulnID: "ALPINE-FIX", Fixed: "1.2.5-r1"}}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "ALPINE-FIX", Severity: "HIGH", Score: 7.5}))
	must(t, st.SyncTargets(ctx, "prod", targets, ""))
	must(t, st.SetImageOrigin(ctx, "image:api", "https://forge.exemple.fr/paiement/api.git", "0123456789abcdef0123456789abcdef01234567"))
	must(t, st.SetImageOrigin(ctx, "image:web", "git@github.com:exemple/catalogue-web.git", "v3"))
	must(t, st.SetFleetRules(ctx, "paiement=namespace:paiement-*\ncatalogue=namespace:catalogue-*", ""))
	must(t, st.SetMeta(ctx, MetaRepoKeys, "github.com/exemple/catalogue-web\ngithub.com/exemple/infra"))
	must(t, st.ReplaceBumps(ctx, "catalogue-web", []Bump{
		{
			ID: "cw-build", Scope: "catalogue-web", Repo: "catalogue-web", File: "Dockerfile", Line: 1, Kind: "image", Name: "golang", Current: "1.22", Latest: "1.25",
			Link: "https://github.com/exemple/catalogue-web/blob/main/Dockerfile#L1",
		},
		{
			ID: "cw-run", Scope: "catalogue-web", Repo: "catalogue-web", File: "Dockerfile", Line: 9, Kind: "image", Name: "alpine", Current: "3.20", Latest: "3.25",
			Link: "https://github.com/exemple/catalogue-web/blob/main/Dockerfile#L9",
		},
		{
			ID: "cw-tool", Scope: "catalogue-web", Repo: "catalogue-web", File: "tools/ci/Dockerfile", Line: 1, Kind: "image", Name: "alpine", Current: "3.19", Latest: "3.25",
			Link: "https://github.com/exemple/catalogue-web/blob/main/tools/ci/Dockerfile#L1",
		},
	}))
	return st
}

func osEndGesture(t *testing.T, plan ActionPlan) Action {
	t.Helper()
	g := byKind(plan, ActOSEnd)
	if len(g) != 1 {
		t.Fatalf("un geste de fin de support attendu : %+v", plan.Actions)
	}
	return g[0]
}

// QA tour 8 : le geste qui reconstruit les images d'un cluster partagé dit, pour chacune, d'où elle
// est construite et l'équipe qui la porte, et se lit équipe par équipe.
func TestRebuildNamesSourceAndTeam(t *testing.T) {
	ctx := context.Background()
	st := sharedCluster(t)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	a := osEndGesture(t, plan)
	want := []ActionBuild{
		{Image: "registry.exemple.fr/catalogue/web", Folder: "catalogue", Repo: "github.com/exemple/catalogue-web", RepoURL: "https://github.com/exemple/catalogue-web", Revision: "v3", Labeled: true, Connected: true},
		{Image: "registry.exemple.fr/paiement/api", Folder: "paiement", Repo: "forge.exemple.fr/paiement/api", RepoURL: "https://forge.exemple.fr/paiement/api", Revision: "0123456789abcdef0123456789abcdef01234567", Labeled: true},
		{Image: "registry.exemple.fr/paiement/worker", Folder: "paiement"},
	}
	if len(a.Builds) != len(want) {
		t.Fatalf("images : %+v", a.Builds)
	}
	for i, w := range want {
		b := a.Builds[i]
		if b.Image != w.Image || b.Folder != w.Folder || b.Repo != w.Repo || b.RepoURL != w.RepoURL || b.Revision != w.Revision || b.Labeled != w.Labeled || b.Connected != w.Connected || len(b.Targets) != 1 {
			t.Errorf("image %d : %+v, attendu %+v", i, b, w)
		}
	}
	// Le Dockerfile du dépôt connecté : la ligne FROM de la distribution (pas le golang qui
	// compile), dans le Dockerfile de la racine ; elle est aussi une déclaration, d'où la PR s'ouvre.
	d := a.Builds[0].Dockerfile
	if d == nil || d.File != "Dockerfile" || d.Line != 9 || d.Latest != "3.25" || !d.CanOpenPR() {
		t.Fatalf("ligne FROM : %+v", d)
	}
	if !slices.ContainsFunc(a.Declared, func(e ActionDecl) bool { return e.File == "Dockerfile" && e.Line == 9 }) || !a.CanOpenPR() {
		t.Errorf("la ligne FROM est une déclaration du geste : %+v", a.Declared)
	}
	if !hasLink(a.Links, "https://forge.exemple.fr/paiement/api") || !hasLink(a.Links, "https://github.com/exemple/catalogue-web") {
		t.Errorf("liens des dépôts : %+v", a.Links)
	}
	steps := strings.Join(a.Steps, "\n")
	for _, w := range []string{
		"Dossier catalogue, à reconstruire par l'équipe qui le porte : registry.exemple.fr/catalogue/web depuis github.com/exemple/catalogue-web (commit v3).",
		"Dossier paiement, à reconstruire par l'équipe qui le porte : registry.exemple.fr/paiement/api depuis forge.exemple.fr/paiement/api (commit 0123456) ; registry.exemple.fr/paiement/worker (dépôt inconnu).",
		`Sans étiquette de source : registry.exemple.fr/paiement/worker. Argonis ne sait pas d'où elle est construite : ajouter au build LABEL org.opencontainers.image.source="https://<forge>/<dépôt>"`,
		"Dépôt non connecté à Argonis : forge.exemple.fr/paiement/api.",
		"catalogue-web : Dockerfile ligne 9 (3.20 → 3.25)",
	} {
		if !strings.Contains(steps, w) {
			t.Errorf("étapes sans %q :\n%s", w, steps)
		}
	}
	if rb := a.RebuildBy(); rb != "à reconstruire par vous : dépôts github.com/exemple/catalogue-web, forge.exemple.fr/paiement/api" {
		t.Errorf("RebuildBy : %q", rb)
	}

	// Le plan d'un dossier ne voit que ses images : une seule ligne, sans « Dossier ».
	plan, err = st.Actions(WithFolder(ctx, "paiement"), "", "")
	must(t, err)
	a = osEndGesture(t, plan)
	if len(a.Builds) != 2 || a.Builds[0].Folder != "paiement" || a.RebuildBy() != "à reconstruire par vous : dépôt forge.exemple.fr/paiement/api" {
		t.Fatalf("dossier paiement : %+v", a.Builds)
	}
	steps = strings.Join(a.Steps, "\n")
	if !strings.Contains(steps, "D'où l'image est construite : registry.exemple.fr/paiement/api depuis forge.exemple.fr/paiement/api (commit 0123456) (dossier paiement).") ||
		strings.Contains(steps, "catalogue") || strings.Contains(steps, "Dossier paiement") {
		t.Errorf("étapes du dossier paiement :\n%s", steps)
	}
}

// Sans étiquette ni Coolify, une image construite sur la machine même ne demande rien : on sait
// d'où elle vient. Un dépôt de Coolify ne se répète pas dans les étapes (il est dans le titre).
func TestRebuildLocalImageSaysNothingNew(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:app", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SyncTargets(ctx, "srv", []Target{{ID: "srv/container:app", Kind: KindContainer, Name: "app", Image: "app-web", Source: "image:app", State: "running", Own: true, Built: true}}, ""))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	g := byKind(plan, ActRebuild)
	if len(g) != 1 || len(g[0].Builds) != 1 || g[0].Builds[0].Repo != "" {
		t.Fatalf("reconstruction : %+v", g)
	}
	if steps := strings.Join(g[0].Steps, "\n"); strings.Contains(steps, "étiquette") || strings.Contains(steps, "D'où") || g[0].RebuildBy() != "" {
		t.Errorf("rien de neuf pour une image construite ici :\n%s", steps)
	}
}

// L'étiquette est relue avec la cible ; une valeur qui n'est pas l'adresse d'un dépôt est ignorée.
func TestImageOriginStored(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:x", []Pkg{{Ecosystem: "npm", Name: "a", Version: "1.0.0"}}, ""))
	must(t, st.SyncTargets(ctx, "srv", []Target{{ID: "srv/container:x", Kind: KindContainer, Name: "x", Image: "x:1", Source: "image:x", State: "running"}}, ""))
	for _, c := range []struct{ source, revision, wantSource, wantRevision string }{
		{"https://github.com/o/r", "abc123", "https://github.com/o/r", "abc123"},
		{"javascript:alert(1)", "abc 123", "", ""},
		{"https://github.com/o/r\"><script>", "abc123", "", "abc123"},
		{"ftp://forge.exemple.fr/o/r", "", "", ""},
		{"forge.exemple.fr/o/r", "", "forge.exemple.fr/o/r", ""},
		{"javascript:alert(1)//x.y/z", "", "", ""},
	} {
		must(t, st.SetImageOrigin(ctx, "image:x", c.source, c.revision))
		ts, err := st.TargetSummary(ctx, "srv/container:x")
		must(t, err)
		if ts.ImageSource != c.wantSource || ts.ImageRevision != c.wantRevision {
			t.Errorf("%q %q : %q %q", c.source, c.revision, ts.ImageSource, ts.ImageRevision)
		}
	}
}

func TestRepoWebURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/o/r.git":            "https://github.com/o/r",
		"http://forge.exemple.fr/g/s/r/":        "https://forge.exemple.fr/g/s/r",
		"git@github.com:o/r.git":                "https://github.com/o/r",
		"https://jeton@github.com/o/r":          "https://github.com/o/r",
		"github.com/o/r":                        "https://github.com/o/r",
		"git+https://gitlab.com/g/r":            "https://gitlab.com/g/r",
		"javascript:alert(1)":                   "",
		"javascript:alert(1)//x.y/z":            "",
		"https:/a.b/c":                          "",
		"https://a.b//c":                        "",
		"https://forge.exemple.fr:port/o/r":     "",
		"file:///etc/passwd":                    "",
		"monrepo":                               "",
		"o/r":                                   "",
		"https://forge.exemple.fr":              "",
		"https://forge.exemple.fr:3000/org/app": "https://forge.exemple.fr:3000/org/app",
	} {
		if got := RepoWebURL(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}
