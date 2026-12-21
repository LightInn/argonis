package collector

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
	"github.com/LightInn/argonis/internal/update"
)

// Les versions publiées de k3s se lisent une fois par jour, comme la dernière version
// d'Argonis, et seulement quand un cluster donne la version de ses nœuds ; le réglage qui coupe
// l'une coupe l'autre (issue 42).
func TestDistroChannelsDaily(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	var asked []string
	fail := false
	c := &Collector{Store: st, VersionCheck: true, DistroCheck: func(_ context.Context, d string) (update.Channels, error) {
		asked = append(asked, d)
		if fail {
			return update.Channels{}, errors.New("hors ligne")
		}
		return update.Channels{Stable: "v1.37.4+k3s1", Branches: map[string]string{"1.35": "v1.35.12+k3s1"}}, nil
	}}

	// Aucun cluster : rien à lire.
	c.distroTick(ctx, false)
	if len(asked) != 0 {
		t.Fatalf("lu sans cluster : %v", asked)
	}
	if err := st.ReplaceKubeCoverage(ctx, "vps1", &report.KubeCluster{Cluster: "prod", Nodes: []string{"p1"}, Versions: map[string]string{"p1": "v1.35.0+k3s1"}}); err != nil {
		t.Fatal(err)
	}
	c.distroChecked = time.Time{} // l'heure de répit passée
	c.distroTick(ctx, false)
	c.distroTick(ctx, false) // le lendemain seulement
	if len(asked) != 1 || asked[0] != report.ManagerK3s {
		t.Fatalf("lectures : %v", asked)
	}
	if v, _ := st.Meta(ctx, store.MetaDistroChannels); v == "" {
		t.Fatal("canaux non gardés")
	}

	// « Vérifier maintenant » relit tout de suite ; hors ligne, l'échec ne fait rien de plus.
	fail = true
	c.distroTick(ctx, true)
	if len(asked) != 2 {
		t.Fatalf("lecture demandée : %v", asked)
	}

	// Réglage coupé : rien ne sort, même sur demande, et les versions déjà lues sont oubliées
	// (elles ne diraient bientôt plus la dernière).
	c.VersionCheck = false
	c.distroTick(ctx, true)
	if len(asked) != 2 {
		t.Fatalf("lu malgré le réglage : %v", asked)
	}
	if v, _ := st.Meta(ctx, store.MetaDistroChannels); v != "" {
		t.Fatalf("canaux gardés malgré le réglage : %s", v)
	}
	// Rétabli : lu de nouveau tout de suite.
	c.VersionCheck, fail = true, false
	c.distroTick(ctx, false)
	if len(asked) != 3 {
		t.Fatalf("lecture après le réglage rétabli : %v", asked)
	}
}
