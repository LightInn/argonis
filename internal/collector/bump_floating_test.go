package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un tag flottant n'a pas de version : c'est le condensat de l'image qui tourne, comparé à
// celui que le registre sert sous ce tag, qui dit si elle est à jour.
func TestContainersVerifiesFloatingTagsByDigest(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	sync := func(digest string) {
		t.Helper()
		if err := st.SyncTargets(ctx, "vps1", []store.Target{
			{ID: "vps1/container:vw", Kind: "container", Name: "vw", Image: "vaultwarden/server:latest", ImageDigest: digest},
			{ID: "vps1/container:runner", Kind: "container", Name: "runner", Image: "myoung34/github-runner:2.339.0", ImageDigest: "sha256:run"},
		}, ""); err != nil {
			t.Fatal(err)
		}
	}
	registry, down := "sha256:new", false
	asked := 0
	b := &Bumper{Store: st, Checker: &bump.Checker{
		ListTags: func(context.Context, string) ([]string, error) {
			return []string{"1.37.4", "1.37.5", "2.339.0", "latest"}, nil
		},
		Labels: func(context.Context, string) map[string]string { return nil },
		TagDigests: func(_ context.Context, ref, _ string) ([]string, error) {
			asked++
			if ref != "vaultwarden/server:latest" {
				t.Errorf("seul le tag flottant se vérifie par condensat, pas %s", ref)
			}
			if down {
				return nil, errors.New("registre injoignable")
			}
			return []string{registry}, nil
		},
	}}
	check := func(digest, want string) {
		t.Helper()
		if _, err := b.Containers(ctx); err != nil {
			t.Fatal(err)
		}
		rows, err := st.LatestVersions(ctx, scopeContainers)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, r := range rows {
			if r.Name == "vaultwarden/server" && r.Current == store.FloatingRef("latest", digest) {
				got = r.Latest
			}
		}
		if got != want {
			t.Errorf("condensat %s : %q, attendu %q (%+v)", digest, got, want, rows)
		}
	}
	sync("sha256:old")
	check("sha256:old", store.FloatingStale("latest"))

	// L'utilisateur retélécharge : le nom de l'image ne change pas, la vérification doit repartir.
	sync("sha256:new")
	if !b.containersChanged(ctx) {
		t.Error("un tag flottant retéléchargé doit relancer la vérification")
	}
	check("sha256:new", store.FloatingRef("latest", "sha256:new"))
	if b.containersChanged(ctx) {
		t.Error("rien n'a changé depuis la vérification")
	}

	// Registre en panne : le dernier résultat connu est gardé.
	down = true
	check("sha256:new", store.FloatingRef("latest", "sha256:new"))
	if asked != 3 {
		t.Errorf("%d questions au registre, attendu 3", asked)
	}
}
