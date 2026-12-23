package web

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un Deployment lu sur trois nœuds : une ligne dans Projets, avec son cluster et son espace de
// noms ; la fiche d'un réplica dit où il tourne et le geste dit où agir, commande comprise.
func TestKubeWorkloadOnScreen(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:web", []store.Pkg{{Ecosystem: "Debian:12", Name: "zlib", Version: "1.2", Location: "var/lib/dpkg/status"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-Z", Severity: "HIGH", Score: 7.1}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "zlib", Version: "1.2"}, []store.PkgVuln{{VulnID: "DEBIAN-Z", Fixed: "1.3"}}))
	for _, n := range []string{"k3s-a", "k3s-b", "k3s-c"} {
		must(st.SyncTargets(ctx, n, []store.Target{{
			ID: n + "/container:boutique/web", Node: n, Kind: store.KindContainer, Name: "boutique/web", Image: "nginx:1.25",
			Source: "image:web", Project: "boutique", Own: true,
			Deploy: &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Cluster: "prod-eu", Namespace: "boutique", Workload: "Deployment/web", Container: "nginx"},
		}}, ""))
	}
	s, _ := New(st, "", "test")
	h := s.Handler()

	_, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil)
	if n := strings.Count(body, `%2Fcontainer:boutique%2Fweb`); n != 2 { // le lien du nom et celui de ses gestes (les nœuds ont aussi leur ligne dans la vue de flotte)
		t.Errorf("une seule ligne attendue pour les trois réplicas, %d liens:\n%s", n, body)
	}
	for _, want := range []string{"prod-eu / boutique", "sur 3 nœuds", `title="k3s-a, k3s-b, k3s-c"`, "1 cible sur"} {
		if !strings.Contains(body, want) {
			t.Errorf("Projets : %q absent", want)
		}
	}

	_, body, _ = get(t, h, "GET", "/targets/k3s-b%2Fcontainer:boutique%2Fweb", nil)
	for _, want := range []string{
		"pod sur 3 nœuds", "<dt>Cluster</dt><dd><code>prod-eu</code>", "<dt>Espace de noms</dt><dd><code>boutique</code>",
		"<code>Deployment/web</code> · conteneur <code>nginx</code>", "k3s-a, k3s-b, k3s-c",
		"Où : Deployment/web, conteneur nginx, espace de noms boutique, cluster prod-eu (réplicas sur 3 nœuds",
		"kubectl -n boutique set image deployment/web nginx=&lt;image&gt;:&lt;nouveau tag&gt;",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("fiche du réplica : %q absent", want)
		}
	}
}

// Une machine nœud d'un cluster le dit, dans Projets comme sur sa fiche.
func TestKubeNodeOnScreen(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "k3s-a", []store.Target{{
		ID: "k3s-a/host", Node: "k3s-a", Kind: store.KindHost, Name: "k3s-a", Source: "host:k3s-a",
		Deploy: &report.Deploy{Cluster: "prod-eu"},
	}}, ""); err != nil {
		t.Fatal(err)
	}
	s, _ := New(st, "", "test")
	h := s.Handler()
	if _, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil); !strings.Contains(body, `hôte, <span title="cluster Kubernetes">nœud de prod-eu</span>`) {
		t.Errorf("Projets :\n%s", body)
	}
	if _, body, _ := get(t, h, "GET", "/targets/k3s-a%2Fhost", nil); !strings.Contains(body, "<dt>Cluster</dt><dd><code>prod-eu</code> (la machine en est un nœud)</dd>") {
		t.Errorf("fiche :\n%s", body)
	}
}
