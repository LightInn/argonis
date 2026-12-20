package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestMachinesSilenceThenBack(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	secret, _, err := st.CreateJoinToken(ctx, time.Hour) // un secondaire n'existe que par son enregistrement
	if err != nil {
		t.Fatal(err)
	}
	if err := st.JoinNode(ctx, secret, "vps2", "clé", "v1"); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchNode(ctx, "vps2", store.RoleSecondary, "v1", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
	}))
	defer srv.Close()
	hooks, err := ParseHooks("discord:" + srv.URL + "/d")
	if err != nil {
		t.Fatal(err)
	}
	n := &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Link: "https://argonis.exemple.org"}

	now := time.Now()
	if err := n.Machines(ctx, now); err != nil || len(bodies) != 0 {
		t.Fatalf("machine à l'heure : %v, %d envois", err, len(bodies))
	}
	later := now.Add(5 * time.Hour)
	for range 2 { // une seule alerte, même si la machine reste silencieuse
		if err := n.Machines(ctx, later); err != nil {
			t.Fatal(err)
		}
	}
	if len(bodies) != 1 {
		t.Fatalf("%d envois, attendu 1", len(bodies))
	}
	for _, want := range []string{"ARGONIS [!] #SILENCE - vps2", "aucun inventaire depuis 5 h", "attendu toutes les 1 h", "/parametres?tab=machines (silencieuse)"} {
		if !strings.Contains(bodies[0], want) {
			t.Errorf("alerte sans %q : %s", want, bodies[0])
		}
	}
	if err := st.TouchNode(ctx, "vps2", store.RoleSecondary, "v1", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	if err := n.Machines(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || !strings.Contains(bodies[1], "#RETOUR - vps2") {
		t.Fatalf("retour non signalé : %q", bodies)
	}
	if silent, _ := st.SilentNodes(ctx); len(silent) != 0 {
		t.Errorf("machine toujours notée silencieuse : %v", silent)
	}
}
