package collector

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Les conteneurs du serveur réel : elasticsearch 7.17 (dernière série 9), mariadb:11 qui suit sa
// série, et postiz-andy:andy construite sur la machine, qu'aucun registre ne connaît.
func TestContainersRecordSeriesAndLocalImages(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	if err := st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:es", Kind: "container", Name: "es", Image: "elasticsearch:7.17.27", ImageDigest: "sha256:es"},
		{ID: "vps1/container:db", Kind: "container", Name: "db", Image: "mariadb:11", ImageDigest: "sha256:db"},
		{ID: "vps1/container:postiz", Kind: "container", Name: "postiz", Image: "postiz-andy:andy"},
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
	if r := got["postiz-andy|andy"]; r.Latest != store.NotPublished {
		t.Errorf("postiz-andy : %+v", rows)
	}
}
