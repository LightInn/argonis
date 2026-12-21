package web

import (
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Tour 7 : l'avancement ne montre pas d'étape « Coolify » quand Coolify n'est pas relié.
func TestRunViewCoolifyStep(t *testing.T) {
	now := time.Now()
	sc := store.Scan{Kind: "full", Phase: store.KindHost, StartedAt: now}
	if v := newRunView(sc, now, false); v.Steps[0].Label != "Hôte" || v.Steps[0].State != "active" || len(v.Steps) != len(fullSteps)-1 {
		t.Errorf("sans Coolify : %+v", v.Steps)
	}
	if v := newRunView(sc, now, true); v.Steps[0].Label != "Coolify" || v.Steps[0].State != "done" {
		t.Errorf("Coolify relié : %+v", v.Steps)
	}
	sc.Phase = "coolify" // en cours de lecture : montré, quoi qu'en dise le relevé précédent
	if v := newRunView(sc, now, false); v.Steps[0].Label != "Coolify" || v.Steps[0].State != "active" {
		t.Errorf("Coolify en cours : %+v", v.Steps)
	}
}
