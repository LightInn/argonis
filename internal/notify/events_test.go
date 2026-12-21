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
	for _, want := range []string{"ARGONIS [!] #SILENCE - vps2", "Rien reçu depuis 5 h", "attendu toutes les 1 h", "/parametres?tab=cluster (silencieuse)"} {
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

// Le journal des accès : une passkey ajoutée et une connexion depuis une adresse jamais vue
// partent en alerte, une seule fois ; la toute première adresse, une adresse connue et un échec
// n'alertent pas.
func TestAccessAlerts(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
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
	log := func(e store.AccessEvent, key string) {
		t.Helper()
		if err := st.LogAccess(ctx, e, key); err != nil {
			t.Fatal(err)
		}
	}
	log(store.AccessEvent{Kind: store.AccessLogin, Method: "passkey", Who: "MacBook", Addr: "203.0.113.9"}, "203.0.113.9") // première adresse
	log(store.AccessEvent{Kind: store.AccessLogin, Method: "passkey", Who: "MacBook", Addr: "203.0.113.9"}, "203.0.113.9") // connue
	log(store.AccessEvent{Kind: store.AccessFailed, Method: "password", Addr: "198.51.100.66"}, "")                        // échec
	log(store.AccessEvent{Kind: store.AccessPasskeyAdded, Method: "code", Who: "Alice", Role: store.RoleReader, Addr: "198.51.100.7"}, "")
	log(store.AccessEvent{Kind: store.AccessLogin, Method: "passkey", Who: "Alice", Role: store.RoleReader, Addr: "198.51.100.7"}, "198.51.100.7")
	for range 2 {
		if err := n.Access(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(bodies) != 1 {
		t.Fatalf("%d envois, attendu 1 (deux événements dans un envoi)", len(bodies))
	}
	for _, want := range []string{"#ACCES - nouvelle passkey", "Passkey « Alice » (lecture seule) ajoutée depuis 198.51.100.7", "#ACCES - adresse nouvelle", "depuis 198.51.100.7, jamais vue", "/parametres?tab=acces (à vérifier)"} {
		if !strings.Contains(bodies[0], want) {
			t.Errorf("alerte sans %q : %s", want, bodies[0])
		}
	}
	if strings.Contains(bodies[0], "203.0.113.9") || strings.Contains(bodies[0], "198.51.100.66") {
		t.Errorf("première adresse ou échec signalés : %s", bodies[0])
	}
}

// L'alerte de silence s'arrête à la fin d'une phrase, jamais au milieu d'un mot (« … ») : la
// page Machines, au bout du lien, dit le reste.
func TestSilenceSummaryEndsOnASentence(t *testing.T) {
	now := time.Now()
	for _, nd := range []store.Node{
		{Name: "srv2", Role: store.RoleSecondary, Version: "v0.18.0", Interval: 5 * time.Minute, LastSeen: now.Add(-16 * time.Minute), LastPoll: now.Add(-16 * time.Minute)},
		{Name: "srv3", Role: store.RoleSecondary, Version: "v0.6.3", Interval: time.Hour, LastSeen: now.Add(-72 * time.Hour)},
		{Name: "srv4", Role: store.RoleSecondary, Version: "v0.18.0"},
	} {
		sum := silenceSummary(nd, now)
		body := Event{Tag: "SILENCE", Subject: nd.Name, Summary: sum, Status: "silencieuse"}.Body()
		if len([]rune(sum)) > eventSummaryMax || strings.Contains(body, "…") || !strings.HasSuffix(sum, ".") || !strings.Contains(sum, "ses failles ne sont plus à jour.") {
			t.Errorf("%s : %q", nd.Name, sum)
		}
	}
	if sum := silenceSummary(store.Node{Name: "srv2", Role: store.RoleSecondary, Version: "v0.18.0", Interval: 5 * time.Minute, LastSeen: now.Add(-16 * time.Minute)}, now); !strings.Contains(sum, "Plus aucun contact : machine éteinte, service arrêté ou réseau coupé.") {
		t.Errorf("la cause tient dans le message : %q", sum)
	}
}
