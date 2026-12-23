package web

import (
	"context"
	"fmt"
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Au-delà de foldAt cibles, Projets ne rend que la ligne de chaque groupe, dont les cibles se
// chargent à l'ouverture ; la vue de flotte replie les machines au-delà de fleetShown.
func TestProjetsFold(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	// 12 machines de 18 conteneurs chacune, en trois projets : 228 cibles.
	for n := range 12 {
		node := fmt.Sprintf("m%02d", n)
		ts := []store.Target{{ID: node + "/host", Kind: store.KindHost, Name: node, Source: "host:" + node}}
		for i := range 18 {
			ts = append(ts, store.Target{
				ID: fmt.Sprintf("%s/container:app-%02d", node, i), Kind: store.KindContainer, Name: fmt.Sprintf("app-%02d", i),
				Image: "nginx:1", Source: "image:nginx", Project: fmt.Sprintf("projet-%d", i%3), State: "running",
			})
		}
		if err := st.SyncTargets(ctx, node, ts, ""); err != nil {
			t.Fatal(err)
		}
	}
	// Un projet qui porte le nom d'un groupe fixe : chacun garde ses cibles.
	if err := st.SyncTargets(ctx, "m12", []store.Target{
		{ID: "m12/container:a", Kind: store.KindContainer, Name: "a", Image: "nginx:1", Source: "image:nginx", Project: "Machines", State: "running"},
		{ID: "m12/container:b", Kind: store.KindContainer, Name: "b", Image: "nginx:1", Source: "image:nginx", Project: "Machines", State: "running"},
	}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	_, body, _ := get(t, h, "GET", "/projets?vue=groupes", nil)
	machines := regexp.MustCompile(`hx-get="(/projets/groupe\?[^"]*g=Machines[^"]*)"`).FindAllStringSubmatch(body, -1)
	if len(machines) != 2 {
		t.Fatalf("deux groupes « Machines » attendus, %d", len(machines))
	}
	for _, m := range machines {
		u := html.UnescapeString(m[1])
		want := 12 // les hôtes
		if strings.Contains(u, "k=project") {
			want = 2
		}
		if _, frag, _ := get(t, h, "GET", u, nil); strings.Count(frag, `class="pt-name"`) != want {
			t.Errorf("%s : %d cibles, attendu %d", u, strings.Count(frag, `class="pt-name"`), want)
		}
	}
	if n := strings.Count(body, `class="pg-lazy"`); n != 5 || strings.Contains(body, `class="pg-targets"`) {
		t.Fatalf("5 groupes repliés attendus, %d, ou des cibles rendues", n)
	}
	if strings.Count(body, `<li class="fleet-row`) != 13 || !strings.Contains(body, `class="fleet-more"`) || !strings.Contains(body, "5 autres machines") {
		t.Error("vue de flotte : 8 lignes, puis les 5 autres repliées")
	}
	lazy := lazyURLs(body)
	pg := lazy["projet-1"]
	if pg == "" {
		t.Fatalf("adresse du groupe projet-1 absente : %v", lazy)
	}
	if code, frag, _ := get(t, h, "GET", pg, nil); code != 200 || strings.Count(frag, `class="pt-name"`) != 72 || !strings.Contains(frag, "m03%2Fcontainer:app-04") {
		t.Errorf("projet-1 : %d, %d cibles", code, strings.Count(frag, `class="pt-name"`))
	}
	if _, frag, _ := get(t, h, "GET", "/projets/groupe?g=disparu", nil); !strings.Contains(frag, "a changé") {
		t.Error("groupe inconnu : la page doit le dire")
	}

	// Par dossier : l'adresse d'un groupe nomme son dossier, et un groupe du même nom
	// ailleurs n'est pas le sien.
	if err := st.SetFleetRules(ctx, "web=project:projet-1", ""); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/projets?vue=groupes&_=dossiers", nil)
	lazy = lazyURLs(body)
	pg = lazy["projet-1"]
	if !strings.Contains(pg, "f=web") {
		t.Fatalf("le groupe projet-1 doit nommer son dossier : %q", pg)
	}
	if _, frag, _ := get(t, h, "GET", pg, nil); strings.Count(frag, `class="pt-name"`) != 72 || !strings.Contains(frag, `class="pg-place"`) {
		t.Error("projet-1 dans web : ses 72 cibles et le pli pour ranger")
	}
	if _, frag, _ := get(t, h, "GET", strings.Replace(pg, "f=web", "f=", 1), nil); !strings.Contains(frag, "a changé") {
		t.Error("projet-1 hors de tout dossier : il n'y est pas")
	}
}

// lazyURLs : l'adresse de chargement de chaque groupe replié, par titre.
func lazyURLs(body string) map[string]string {
	out := map[string]string{}
	re := regexp.MustCompile(`<span class="pg-title">([^<]*)</span>(?s:.*?)hx-get="([^"]*)"`)
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		out[html.UnescapeString(m[1])] = html.UnescapeString(m[2])
	}
	return out
}
