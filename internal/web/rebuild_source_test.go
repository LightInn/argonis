package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// QA tour 8 : dans À faire, le geste qui reconstruit les images d'un cluster partagé se lit équipe
// par équipe ; le dépôt de chaque image est un lien, et la ligne FROM du Dockerfile d'un dépôt
// connecté propose sa PR.
func TestRebuildShowsSourceAndTeam(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pod := func(ns, name, src string) store.Target {
		return store.Target{
			ID: "prod/container:" + ns + "/" + name, Kind: "container", Name: ns + "/" + name, Image: "registry.exemple.fr/" + ns + "/" + name + ":1",
			ImageDigest: "sha256:" + name, Source: src, State: "running", Own: true, Project: ns,
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Cluster: "prod", Namespace: ns, Workload: "Deployment/" + name, Container: name},
		}
	}
	targets := []store.Target{pod("paiement-api", "api", "image:api"), pod("catalogue-web", "web", "image:web")}
	for _, tg := range targets {
		must(st.ReplacePackages(ctx, tg.Source, []store.Pkg{{Ecosystem: "Alpine:v3.20", Name: "musl", Version: "1.2.5-r0", Location: "lib/apk/db/installed"}}, ""))
	}
	must(st.UpsertVuln(ctx, store.Vuln{ID: "ALPINE-FIX", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Alpine:v3.20", Name: "musl", Version: "1.2.5-r0"}, []store.PkgVuln{{VulnID: "ALPINE-FIX", Fixed: "1.2.5-r1"}}))
	must(st.SyncTargets(ctx, "prod", targets, ""))
	must(st.SetImageOrigin(ctx, "image:api", "https://forge.exemple.fr/paiement/api", ""))
	must(st.SetImageOrigin(ctx, "image:web", "https://github.com/exemple/catalogue-web", ""))
	must(st.SetFleetRules(ctx, "paiement=namespace:paiement-*\ncatalogue=namespace:catalogue-*", ""))
	must(st.SetMeta(ctx, store.MetaRepoCount, "1"))
	must(st.SetMeta(ctx, store.MetaRepoKeys, "github.com/exemple/catalogue-web"))
	must(st.ReplaceBumps(ctx, "catalogue-web", []store.Bump{{
		ID: "cw", Scope: "catalogue-web", Repo: "catalogue-web", File: "Dockerfile", Line: 9, Kind: "image", Name: "alpine", Current: "3.20", Latest: "3.25",
		Link: "https://github.com/exemple/catalogue-web/blob/main/Dockerfile#L9",
	}}))
	srv, _ := New(st, "", "test")
	body := getGestes(t, srv.Handler(), "/correctifs")
	for _, want := range []string{
		"Dossier catalogue, à reconstruire par l&#39;équipe qui le porte : registry.exemple.fr/catalogue-web/web depuis github.com/exemple/catalogue-web.",
		"Dossier paiement, à reconstruire par l&#39;équipe qui le porte : registry.exemple.fr/paiement-api/api depuis forge.exemple.fr/paiement/api.",
		`href="https://forge.exemple.fr/paiement/api" target="_blank" rel="noopener">Dépôt forge.exemple.fr/paiement/api ↗</a>`,
		`href="https://github.com/exemple/catalogue-web/blob/main/Dockerfile#L9"`,
		`<input type="hidden" name="file" value="Dockerfile">`,
		"Ouvrir la PR",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
}
