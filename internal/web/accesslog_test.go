package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Le journal note les échecs, une connexion HTTP Basic une seule fois pour des requêtes
// répétées, l'ajout d'une passkey et la connexion qui suit ; rien pour une simple visite par
// session. La page Accès en montre les dernières lignes.
func TestAccessJournal(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	h := srv.Handler()
	c := newClient(t, h)
	c.do(http.MethodGet, "/failles", nil, basicHdr("faux"))
	c.do(http.MethodGet, "/failles", nil, basicHdr("faux"))
	for range 3 {
		if rec := c.do(http.MethodGet, "/failles", nil, basicHdr("secret")); rec.Code != http.StatusOK {
			t.Fatalf("Basic : %d", rec.Code)
		}
	}
	code, _, err := st.CreatePasskeyCode(t.Context(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	k := newClient(t, h)
	if s, out := k.enroll(newAuthenticator(t), code, "portable"); s != http.StatusOK {
		t.Fatalf("enregistrement : %d %v", s, out)
	}
	before, _ := st.AccessLog(t.Context(), 100)
	for range 3 {
		k.do(http.MethodGet, "/failles", nil, nil)
	}
	log, err := st.AccessLog(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) != len(before) {
		t.Errorf("visites par session notées : %d lignes au lieu de %d", len(log), len(before))
	}
	var got []string
	for i := len(log) - 1; i >= 0; i-- {
		got = append(got, log[i].What())
	}
	want := []string{"échecs par mot de passe", "connexion par mot de passe", "passkey ajoutée avec un code", "connexion par passkey"}
	if strings.Join(got, " | ") != strings.Join(want, " | ") {
		t.Errorf("journal : %q, attendu %q", got, want)
	}
	if log[len(log)-1].Count != 2 {
		t.Errorf("échecs regroupés : %d", log[len(log)-1].Count)
	}
	page := k.do(http.MethodGet, "/parametres?tab=acces", nil, nil).Body.String()
	for _, want := range []string{"Journal des accès", "passkey ajoutée avec un code", "<b>portable</b>", "× 2"} {
		if !strings.Contains(page, want) {
			t.Errorf("page Accès sans %q", want)
		}
	}
	if log[0].Kind != store.AccessLogin || log[0].Who != "portable" {
		t.Errorf("dernière ligne : %+v", log[0])
	}
	// Sans destination d'alerte, la page ne promet pas d'alerte : elle dit qu'aucune ne part.
	if !strings.Contains(page, "Aucune destination d'alerte") || strings.Contains(page, "part aussi en alerte") {
		t.Error("page Accès sans destination : alerte promise ou absence non dite")
	}
	if _, err := settings.Save(t.Context(), st, srv.Fallback, settings.Change{Append: map[string]string{"alerts.webhooks": "https://ntfy.sh/argonis-essai"}}); err != nil {
		t.Fatal(err)
	}
	page = k.do(http.MethodGet, "/parametres?tab=acces", nil, nil).Body.String()
	if strings.Contains(page, "Aucune destination d'alerte") || !strings.Contains(page, "part aussi en alerte") {
		t.Error("page Accès avec une destination : alerte non annoncée")
	}
}

// Beaucoup d'adresses qui échouent en même temps ne font pas écrire la base à chaque essai :
// au-delà du débit, les échecs sont comptés puis écrits en une ligne regroupée.
func TestFailuresGroupedBeyondRate(t *testing.T) {
	srv, st := authServer(t, "secret", false)
	h := srv.Handler()
	const n = 60
	for i := range n {
		c := newClient(t, h)
		c.ip = fmt.Sprintf("2001:db8:%x::1", i) // un /64 chacune, comme depuis un /48
		c.do(http.MethodGet, "/failles", nil, basicHdr("faux"))
	}
	log, err := st.AccessLog(t.Context(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(log) > int(failLogBurst)+1 {
		t.Fatalf("%d échecs écrits un à un, attendu %d au plus", len(log), int(failLogBurst)+1)
	}
	written := len(log)
	srv.auth.mu.Lock()
	srv.auth.failLog.at = srv.auth.failLog.at.Add(-5 * time.Second) // le débit se reconstitue
	srv.auth.mu.Unlock()
	c := newClient(t, h)
	c.ip = "198.51.100.7"
	c.do(http.MethodGet, "/failles", nil, basicHdr("faux"))
	log, _ = st.AccessLog(t.Context(), 1000)
	total := 0
	var grouped *store.AccessEvent
	for i := range log {
		total += max(log[i].Count, 1)
		if log[i].Method == store.AccessGrouped {
			grouped = &log[i]
		}
	}
	if grouped == nil || total != n+1 || len(log) != written+2 {
		t.Fatalf("après la pause : %d lignes, %d échecs comptés, regroupée %+v", len(log), total, grouped)
	}
	if want := fmt.Sprintf("%d adresse(s)", n-written); grouped.Addr != want || grouped.What() != "échecs au-delà du débit, regroupés" {
		t.Errorf("ligne regroupée : %q %q, attendu %q", grouped.Addr, grouped.What(), want)
	}
}
