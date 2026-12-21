package intrusiontest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un serveur Debian neuf se met en route en relisant quelques lignes : tout le reste est
// démontrablement d'origine, et chaque ligne à regarder dit pourquoi.
func TestFreshDebianOnboarding(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	if err := Pass(ctx, st, "srv-neuf", FreshDebian("debian", 1, "203.0.113.10"), time.Now()); err != nil {
		t.Fatal(err)
	}
	nodes, _ := st.IntrusionNodes(ctx, store.WholeFleet)
	if r := nodes[0].LastRun; r == nil || !r.OK || len(r.Unreadable) != 0 || len(r.Unavailable) != 0 {
		t.Fatalf("passage : %+v", r)
	}
	pend, _ := st.PendingBaseline(ctx, "srv-neuf")
	review, expected := store.SplitPending(pend)
	var lines []string
	for _, e := range review {
		if e.Reason == "" {
			t.Errorf("%s : à regarder sans raison", e.Key)
		}
		lines = append(lines, e.Key+" — "+e.Reason)
	}
	t.Logf("%d attendus, %d à regarder :\n%s", len(expected), len(review), strings.Join(lines, "\n"))
	if len(expected) < 80 || len(review) > 25 {
		t.Fatalf("%d attendus, %d à regarder : trop à relire pour un serveur neuf", len(expected), len(review))
	}
	if review[0].Key != "user:root" || review[1].Key != "user:debian" || review[2].Key != "group:sudo" {
		t.Errorf("les comptes et droits d'administration d'abord : %s, %s, %s", review[0].Key, review[1].Key, review[2].Key)
	}
	for _, k := range []string{"user:root", "user:debian", "group:sudo"} {
		found := false
		for _, e := range review {
			found = found || e.Key == k
		}
		if !found {
			t.Errorf("%s doit être à regarder", k)
		}
	}
}
