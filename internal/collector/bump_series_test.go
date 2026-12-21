package collector

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Les conteneurs du serveur réel : elasticsearch 7.17 (dernière série 9), mariadb:11 qui suit sa
// série, et postiz-custom:local construite sur la machine, qu'aucun registre ne connaît.
func TestContainersRecordSeriesAndLocalImages(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:es", Kind: "container", Name: "es", Image: "elasticsearch:7.17.27", ImageDigest: "sha256:es"},
		{ID: "vps1/container:db", Kind: "container", Name: "db", Image: "mariadb:11", ImageDigest: "sha256:db"},
		{ID: "vps1/container:postiz", Kind: "container", Name: "postiz", Image: "postiz-custom:local"},
	}, ""); err != nil {
		t.Fatal(err)
	}
	b := &Bumper{Store: st, Checker: &bump.Checker{
		HTTP:   http.DefaultClient,
		Labels: func(context.Context, string) map[string]string { return nil },
		ListTags: func(_ context.Context, repo string) ([]string, error) {
			switch repo {
			case "elasticsearch":
				return []string{"7.17.27", "7.17.29", "8.19.3", "9.6.0"}, nil
			case "mariadb":
				return []string{"11", "11.8.2", "12", "13"}, nil
			}
			return nil, &transport.Error{StatusCode: http.StatusUnauthorized}
		},
		TagDigests: func(_ context.Context, ref, _ string) ([]string, error) {
			if ref != "mariadb:11" {
				t.Errorf("condensat demandé pour %s", ref)
			}
			return []string{"sha256:db"}, nil
		},
	}}
	if e, err := b.Containers(ctx); err != nil || e != "" {
		t.Fatalf("une image locale n'est pas une panne : e=%q err=%v", e, err)
	}
	rows, err := st.LatestVersions(ctx, scopeContainers)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.LatestVersion{}
	for _, r := range rows {
		got[r.Name+"|"+r.Current] = r
	}
	if r := got["elasticsearch|7.17.27"]; r.Latest != "9.6.0" || r.Series != "7.17.29" {
		t.Errorf("elasticsearch : %+v", r)
	}
	if r := got["mariadb|"+store.FloatingRef("11", "sha256:db")]; r.Latest != store.FloatingRef("11", "sha256:db") {
		t.Errorf("mariadb:11 doit se comparer par condensat : %+v", rows)
	}
	if r := got["postiz-custom|local"]; r.Latest != store.NotPublished {
		t.Errorf("postiz-custom : %+v", rows)
	}
}

// Un refus d'un registre privé (hôte nommé) ou d'une image tirée de Docker Hub (avec condensat)
// reste une vérification impossible, signalée : l'utilisateur doit pouvoir donner ses identifiants.
func TestPrivateRegistryRefusalStaysReported(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:a", Kind: "container", Name: "a", Image: "ghcr.io/me/app:1.0.0"},
		{ID: "vps1/container:b", Kind: "container", Name: "b", Image: "me/private:2.0.0", ImageDigest: "sha256:b"},
	}, ""); err != nil {
		t.Fatal(err)
	}
	b := &Bumper{Store: st, Checker: &bump.Checker{
		HTTP:   http.DefaultClient,
		Labels: func(context.Context, string) map[string]string { return nil },
		ListTags: func(context.Context, string) ([]string, error) {
			return nil, &transport.Error{StatusCode: http.StatusUnauthorized}
		},
		TagDigests: func(context.Context, string, string) ([]string, error) { return nil, nil },
	}}
	e, err := b.Containers(ctx)
	if err != nil || !strings.Contains(e, "2 vérification(s) en échec") {
		t.Errorf("les refus doivent être signalés : e=%q err=%v", e, err)
	}
	rows, err := st.LatestVersions(ctx, scopeContainers)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Latest == store.NotPublished {
			t.Errorf("image d'un registre prise pour une image locale : %+v", r)
		}
	}
}
