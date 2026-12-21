package collector

import (
	"testing"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/report"
)

// Une image construite sur la machine est développée par vous ; celle construite par compose en
// CI et tirée d'un registre l'est aussi, sans être construite ici, et garde son condensat ; celle
// d'un registre public reste utilisée telle quelle.
func TestBuiltImageIsReportedOwn(t *testing.T) {
	var iv Inventorier
	r := &report.Report{}
	iv.containers(r, []docker.Container{
		{Name: "app-web-1", Image: "app-web", ImageID: "sha256:a", State: "running", Built: true},
		{Name: "redis", Image: "redis:7", ImageID: "sha256:b", State: "running", Digest: "sha256:r"},
		{Name: "app-1", Image: "ghcr.io/moi/app:latest", ImageID: "sha256:c", State: "running", Digest: "sha256:77aa", Own: true},
	})
	if c := r.Containers[0]; !c.Own || !c.Built {
		t.Errorf("image construite ici : %+v", c)
	}
	if c := r.Containers[1]; c.Own || c.Built {
		t.Errorf("image d'un registre : %+v", c)
	}
	if c := r.Containers[2]; !c.Own || c.Built || c.ImageDigest != "sha256:77aa" {
		t.Errorf("construite par compose en CI, tirée : %+v", c)
	}
}
