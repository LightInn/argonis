package web

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Mise en route sur des machines neuves types : combien de lignes relire avant de valider, et
// pourquoi chacune est montrée. Ce qui vient de la distribution, de Docker, de Coolify, de k3s
// ou de cloud-init est reconnu « d'origine », avec sa provenance.
func TestIntrusionProfilesOnboarding(t *testing.T) {
	// Au plus, à regarder : comptes, droits d'administration, clés sans provenance, connexions
	// et ports ouverts à tout le réseau. Aucun fichier de la distribution ni des outils.
	most := map[string]int{"debian13": 8, "debian13-cloud": 5, "ubuntu2404": 9, "coolify": 11, "k3s": 13}
	for _, p := range intrusiontest.Profiles() {
		t.Run(p.Name, func(t *testing.T) {
			st := storetest.Open(t)
			ctx := context.Background()
			if err := intrusiontest.Pass(ctx, st, p.Name, p.Build(), time.Now()); err != nil {
				t.Fatal(err)
			}
			nodes, _ := st.IntrusionNodes(ctx)
			if r := nodes[0].LastRun; r == nil || !r.OK || len(r.Unreadable) != 0 {
				t.Fatalf("passage : %+v", r)
			}
			pend, _ := st.PendingBaseline(ctx, p.Name)
			review, expected := store.SplitPending(pend)
			rows := groupReview(review)
			var b strings.Builder
			for _, r := range rows {
				fmt.Fprintf(&b, "  %s — %s. Si ce n'est pas vous : %s.\n", r.Title, r.Reason, r.Hint)
			}
			t.Logf("%s : %d attendus, %d à regarder en %d lignes\n%s", p.Title, len(expected), len(review), len(rows), b.String())
			if len(review) > most[p.Name] {
				t.Errorf("%d à regarder, %d au plus", len(review), most[p.Name])
			}
			for _, r := range rows {
				if r.Hint == "" {
					t.Errorf("%s : rien ne dit que faire si ce n'est pas vous", r.Title)
				}
			}
			for _, e := range review {
				if e.Check == "demarrage" || e.Check == "sudoers" || e.Check == "cron" || e.Check == "systemd" {
					t.Errorf("fichier à regarder sur une machine neuve : %s (%s)", e.Path, e.Reason)
				}
			}
		})
	}
}
