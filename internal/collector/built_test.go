package collector

import (
	"testing"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/report"
)

// Une image construite sur la machine est développée par vous ; celle d'un registre public reste
// utilisée telle quelle.
func TestBuiltImageIsReportedOwn(t *testing.T) {
	var iv Inventorier
	r := &report.Report{}
	iv.containers(r, []docker.Container{
		{Name: "app-web-1", Image: "app-web", ImageID: "sha256:a", State: "running", Built: true},
		{Name: "redis", Image: "redis:7", ImageID: "sha256:b", State: "running", Digest: "sha256:r"},
	})
	if c := r.Containers[0]; !c.Own || !c.Built {
		t.Errorf("image construite ici : %+v", c)
	}
	if c := r.Containers[1]; c.Own || c.Built {
		t.Errorf("image d'un registre : %+v", c)
	}
}
