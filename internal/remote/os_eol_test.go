package remote

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Le geste `os_eol` porte son système ; le plan compte ce qui attend pour rien.
func TestPlanOfOSEnd(t *testing.T) {
	o := &store.OSEnd{
		Distro: "Debian", Version: "11", Phase: store.OSEnded, Paid: true, Next: "13",
		EOL: time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC), Extended: time.Date(2031, 6, 30, 0, 0, 0, 0, time.UTC),
	}
	p := PlanOf(store.ActionPlan{Waiting: 5, WaitingNever: 3, Actions: []store.Action{{
		ID: "os_eol|debian:11", Kind: store.ActOSEnd, OS: &store.ActionOSEnd{OSEnd: o, Machines: []string{"vieux"}, Waiting: 3},
	}}})
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"waiting_never":3`, `"waiting_followed":0`, `"os":{"distro":"Debian","version":"11","phase":"ended","eol":"2026-08-31","extended":"2031-06-30","paid":true,"next":"13","machines":["vieux"],"instances":[],"images":[],"waiting":3,"waiting_relevant":0}`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("sans %s :\n%s", want, b)
		}
	}
	if q := PlanOf(store.ActionPlan{Actions: []store.Action{{ID: "host|x", Kind: store.ActHost}}}); q.Actions[0].OS != nil {
		t.Error("os sur un autre geste")
	}
}
