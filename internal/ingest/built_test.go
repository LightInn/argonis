package ingest

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// L'image construite sur un secondaire le reste chez le principal ; un secondaire plus ancien ne
// le dit pas, et rien ne change pour lui.
func TestContainerTargetKeepsBuilt(t *testing.T) {
	if tg := containerTarget("vps2", report.Container{Name: "app-web-1", Image: "app-web", ImageID: "sha256:a", Own: true, Built: true}, nil); !tg.Own || !tg.Built {
		t.Errorf("construite sur le secondaire : %+v", tg)
	}
	if tg := containerTarget("vps2", report.Container{Name: "app-web-1", Image: "app-web", ImageID: "sha256:a"}, nil); tg.Own || tg.Built {
		t.Errorf("secondaire plus ancien : %+v", tg)
	}
}
