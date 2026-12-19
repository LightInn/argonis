package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

func latestOf(t *testing.T, st *store.Store, scope string) map[string]string {
	t.Helper()
	rows, err := st.LatestVersions(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r.Kind+"|"+r.Name+"|"+r.Current] = r.Latest
	}
	return out
}

// Les images et les charts qui tournent sont vérifiés, déclarés dans un dépôt ou non, et une image
// déjà à jour est retenue comme telle (sans mise à jour à lister).
func TestContainersRecordsUpToDateImagesAndCharts(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ah := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ah++
		switch r.URL.Path {
		case "/api/v1/packages/search":
			w.Write([]byte(`{"packages":[{"name":"gatus","repository":{"name":"twin"}}]}`))
		case "/api/v1/packages/helm/twin/gatus":
			w.Write([]byte(`{"available_versions":[{"version":"1.5.0"},{"version":"1.4.0"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	flux := func(chart, ver string) *report.Deploy {
		return &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "m", Release: chart, Chart: chart, ChartVersion: ver}
	}
	if err := st.SyncTargets(ctx, "srv", []store.Target{
		{ID: "n/container:a", Kind: "container", Name: "a", Image: "docker.io/library/zk:3.9.1"},
		{ID: "n/container:b", Kind: "container", Name: "b", Image: "acme/app:1.0.0"},
		{ID: "n/container:c", Kind: "container", Name: "c", Image: "twin/gatus:v5", Deploy: flux("gatus", "1.5.0"), Platform: true},
		{ID: "n/container:d", Kind: "container", Name: "d", Image: "twin/gatus:v4", Deploy: flux("gatus", "1.4.0")},
	}, ""); err != nil {
		t.Fatal(err)
	}
	b := &Bumper{Store: st, Checker: &bump.Checker{
		HTTP: srv.Client(), ArtifactHubAPI: srv.URL, ArtifactHubEvery: -1,
		Labels: func(context.Context, string) map[string]string { return nil },
		ListTags: func(_ context.Context, repo string) ([]string, error) {
			switch repo {
			case "docker.io/library/zk", "index.docker.io/library/zk", "zk":
				return []string{"3.9.0", "3.9.1"}, nil
			case "acme/app", "index.docker.io/acme/app":
				return []string{"1.0.0", "1.1.0"}, nil
			}
			return []string{"v5"}, nil
		},
	}}
	if e, err := b.Containers(ctx); err != nil || e != "" {
		t.Fatalf("e=%q err=%v", e, err)
	}
	img := latestOf(t, st, "conteneurs")
	if img["image|docker.io/library/zk|3.9.1"] != "3.9.1" || img["image|acme/app|1.0.0"] != "1.1.0" {
		t.Errorf("images : %v", img)
	}
	ch := latestOf(t, st, "charts")
	if ch["helm|gatus|1.5.0"] != "1.5.0" || ch["helm|gatus|1.4.0"] != "1.5.0" {
		t.Errorf("charts : %v", ch)
	}
	// Les résultats récents ne sont pas redemandés à ArtifactHub.
	before := ah
	if _, err := b.Charts(ctx); err != nil || ah != before {
		t.Errorf("ArtifactHub rappelé : %d → %d (%v)", before, ah, err)
	}
	// Un chart que personne ne peut départager n'est pas une panne : « inconnu », sans erreur.
	if err := st.SyncTargets(ctx, "srv", []store.Target{{ID: "n/container:e", Kind: "container", Name: "e", Image: "x/y:1", Deploy: flux("gatus", "9.9.9")}}, ""); err != nil {
		t.Fatal(err)
	}
	if e, err := b.Charts(ctx); err != nil || e != "" {
		t.Errorf("e=%q err=%v", e, err)
	}
	if ch = latestOf(t, st, "charts"); len(ch) != 0 {
		t.Errorf("charts : %v", ch)
	}
}

// Une vérification en échec garde le dernier résultat connu : un registre muet un soir ne fait pas
// revenir un geste urgent.
func TestVerifiedKeptOnFailure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SyncTargets(ctx, "srv", []store.Target{{ID: "n/container:a", Kind: "container", Name: "a", Image: "zk:3.9.1"}}, ""); err != nil {
		t.Fatal(err)
	}
	fail := false
	b := &Bumper{Store: st, Checker: &bump.Checker{
		HTTP:   http.DefaultClient,
		Labels: func(context.Context, string) map[string]string { return nil },
		ListTags: func(context.Context, string) ([]string, error) {
			if fail {
				return nil, context.DeadlineExceeded
			}
			return []string{"3.9.1"}, nil
		},
	}}
	if _, err := b.Containers(ctx); err != nil {
		t.Fatal(err)
	}
	fail = true
	if e, _ := b.Containers(ctx); e == "" {
		t.Error("l'échec doit être signalé")
	}
	if got := latestOf(t, st, "conteneurs"); got["image|zk|3.9.1"] != "3.9.1" {
		t.Errorf("l'ancien résultat doit survivre : %v", got)
	}
}
