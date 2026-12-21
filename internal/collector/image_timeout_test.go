package collector

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/report"
)

// Une image dont l'analyse ne finit pas est abandonnée après le délai, notée en erreur, et
// n'empêche pas les suivantes de passer (ni le tour d'aboutir).
func TestImageTimeoutDoesNotBlockTheRound(t *testing.T) {
	iv := Inventorier{TmpDir: t.TempDir(), ImageTimeout: 20 * time.Millisecond, Runtime: stuckRuntime{}}
	r := report.Report{Images: map[string]report.Inventory{}}
	byImage := map[string]docker.Container{"sha256:big": {Image: "postiz:local", ImageID: "sha256:big"}, "sha256:ok": {Image: "redis:7", ImageID: "sha256:ok"}}
	iv.ScanImage = func(ctx context.Context, tar string) ([]inventory.Package, error) {
		if strings.Contains(tar, "big") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []inventory.Package{{Ecosystem: "Alpine:v3.22", Name: "musl", Version: "1.2.5"}}, nil
	}
	if err := iv.images(context.Background(), &r, byImage, []string{"sha256:big", "sha256:ok"}); err != nil {
		t.Fatal(err)
	}
	if e := r.Images["sha256:big"].Error; !strings.Contains(e, "abandonnée") {
		t.Errorf("image bloquée : %q", e)
	}
	if len(r.Images["sha256:ok"].Packages) != 1 || len(r.Warnings) != 1 {
		t.Errorf("l'image suivante doit passer : %+v, avertissements %v", r.Images["sha256:ok"], r.Warnings)
	}
}

type stuckRuntime struct{}

func (stuckRuntime) Containers(context.Context) ([]docker.Container, error) { return nil, nil }

func (stuckRuntime) SaveImage(_ context.Context, id, dir string) (string, error) {
	p := filepath.Join(dir, strings.TrimPrefix(id, "sha256:")+".tar")
	return p, os.WriteFile(p, nil, 0o600)
}
