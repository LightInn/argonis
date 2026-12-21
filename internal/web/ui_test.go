package web

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPairPanelSurvivesPolling(t *testing.T) {
	st := seed(t)
	s, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	s.API = APIInfo{Enabled: true, URL: "https://x:8486", Pin: "ab", Instance: "i"}
	h := s.Handler()
	hx := map[string]string{"HX-Request": "true"}

	code, body, _ := get(t, h, "POST", "/devices/pair", hx)
	if code != 200 || !strings.Contains(body, `id="pair-link"`) || !strings.Contains(body, `hx-swap-oob="outerHTML"`) ||
		!strings.Contains(body, `/devices?watch=1`) {
		t.Fatalf("panneau ou surveillance manquants (%d):\n%s", code, body)
	}
	// Le sondage ne doit jamais vider le panneau tant qu'aucun appareil n'est arrivé.
	_, body, _ = get(t, h, "GET", "/devices?watch=1", hx)
	if strings.Contains(body, `id="pair-slot"`) || !strings.Contains(body, `/devices?watch=1`) {
		t.Fatalf("le sondage doit continuer sans fermer le panneau:\n%s", body)
	}
	_, body, _ = get(t, h, "POST", "/devices/pair/close", hx)
	if !strings.Contains(body, `id="pair-slot" hx-swap-oob="true"`) || strings.Contains(body, "watch=1") {
		t.Fatalf("la fermeture doit vider le panneau et arrêter le sondage:\n%s", body)
	}
}

func TestRunningScanShowsProgress(t *testing.T) {
	st := seed(t)
	id, err := st.StartScan(context.Background(), "full")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetScanProgress(context.Background(), id, "images", "blog:latest", 2, 5); err != nil {
		t.Fatal(err)
	}
	s, _ := New(st, "", "test")
	_, body, _ := get(t, s.Handler(), "GET", "/status", nil)
	for _, want := range []string{"Analyse des images : 3 sur 5", "blog:latest", `value="40"`, "step-active"} {
		if !strings.Contains(body, want) {
			t.Errorf("%q absent:\n%s", want, body)
		}
	}
}

func TestUpdateBox(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	s, _ := New(st, "", "0.2.0")
	_ = st.SetMeta(ctx, "update_latest", "v0.3.0")
	hx := map[string]string{"HX-Request": "true"}
	_, body, _ := get(t, s.Handler(), "GET", "/update", nil)
	if !strings.Contains(body, "Version v0.3.0 disponible") {
		t.Fatalf("bouton absent:\n%s", body)
	}
	if c, _, _ := get(t, s.Handler(), "POST", "/update", nil); c != 403 {
		t.Fatalf("POST sans htmx accepté: %d", c)
	}
	_, body, _ = get(t, s.Handler(), "POST", "/update", hx)
	if !strings.Contains(body, "Mise à jour en cours") {
		t.Fatalf("état en cours absent:\n%s", body)
	}
	if v, _ := st.Meta(ctx, "update_request"); v == "" {
		t.Fatal("demande non enregistrée")
	}
}

// Le bouton « Redémarrer » dépose une demande que le collecteur (root) consomme, et la
// boîte attend son retour pour recharger la page.
func TestRestartRequest(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	s, _ := New(st, "", "0.2.0")
	_, body, _ := get(t, s.Handler(), "GET", "/update", nil)
	if !strings.Contains(body, `hx-post="/restart"`) {
		t.Fatalf("bouton de redémarrage absent:\n%s", body)
	}
	if c, _, _ := get(t, s.Handler(), "POST", "/restart", nil); c != 403 {
		t.Fatalf("POST sans htmx accepté: %d", c)
	}
	_, body, _ = get(t, s.Handler(), "POST", "/restart", map[string]string{"HX-Request": "true"})
	if !strings.Contains(body, "Redémarrage d'Argonis") || !strings.Contains(body, "was=restart") {
		t.Fatalf("attente du redémarrage absente:\n%s", body)
	}
	if v, _ := st.Meta(ctx, "restart_request"); v == "" {
		t.Fatal("demande non enregistrée")
	}
	// Demande prise par le collecteur, services revenus : la page se recharge.
	_, _ = st.TakeMeta(ctx, "restart_request")
	_, _, hdr := get(t, s.Handler(), "GET", "/update?was=restart", nil)
	if hdr.Get("HX-Refresh") != "true" {
		t.Fatal("la page doit se recharger après le redémarrage")
	}
}

// Les boutons d'un secondaire déposent une tâche de la liste fermée, et rien d'autre.
func TestNodeTaskButtons(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	secret, _, _ := st.CreateJoinToken(ctx, time.Hour)
	if err := st.JoinNode(ctx, secret, "vps2", "clé", "v1"); err != nil {
		t.Fatal(err)
	}
	s, _ := New(st, "", "0.2.0")
	h := s.Handler()
	_, body, _ := get(t, h, "GET", "/nodes", nil)
	// Muet : la cause est sous son nom (« Aucun contact depuis l'enregistrement… ») ; le pilotage
	// dit seulement qu'il est indisponible, sans la répéter.
	if !strings.Contains(body, `<span class="muted">indisponible</span>`) || !strings.Contains(body, "Aucun contact depuis") || strings.Contains(body, "chercher ses tâches") {
		t.Fatalf("un secondaire jamais passé n'est pas pilotable, cause dite une fois:\n%s", body)
	}
	if _, _, err := st.TakeNodeTask(ctx, "vps2", ""); err != nil { // le secondaire passe
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/nodes", nil)
	if !strings.Contains(body, `hx-post="/nodes/vps2/task/restart"`) {
		t.Fatalf("boutons absents:\n%s", body)
	}
	// Scanner, Redémarrer, Mettre à jour et Supprimer tiennent dans un seul menu par ligne.
	if strings.Count(body, `class="node-menu"`) != 1 || strings.Index(body, `class="node-menu"`) > strings.Index(body, "/task/scan") {
		t.Fatalf("un menu par secondaire attendu, boutons dedans:\n%s", body)
	}
	if c, _, _ := get(t, h, "POST", "/nodes/vps2/task/scan", nil); c != 403 {
		t.Fatalf("POST sans htmx accepté: %d", c)
	}
	hx := map[string]string{"HX-Request": "true"}
	if c, _, _ := get(t, h, "POST", "/nodes/vps2/task/shell", hx); c != 400 {
		t.Fatalf("tâche hors liste acceptée: %d", c)
	}
	c, body, _ := get(t, h, "POST", "/nodes/vps2/task/scan", hx)
	if c != 200 || !strings.Contains(body, "en attente du secondaire") || !strings.Contains(body, `hx-get="/nodes"`) {
		t.Fatalf("demande %d:\n%s", c, body)
	}
}

// Un secondaire se supprime depuis le dashboard (machine enregistrée deux fois, remplacée) ;
// le principal n'a pas de bouton et ne se supprime pas.
func TestRemoveNodeButton(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	secret, _, _ := st.CreateJoinToken(ctx, time.Hour)
	if err := st.JoinNode(ctx, secret, "vps2", "clé", "v1"); err != nil {
		t.Fatal(err)
	}
	s, _ := New(st, "", "0.2.0")
	h := s.Handler()
	_, body, _ := get(t, h, "GET", "/nodes", nil)
	if strings.Count(body, `/remove"`) != 1 || !strings.Contains(body, `hx-post="/nodes/vps2/remove"`) {
		t.Fatalf("un seul bouton Supprimer attendu, sur le secondaire:\n%s", body)
	}
	if c, _, _ := get(t, h, "POST", "/nodes/vps2/remove", nil); c != 403 {
		t.Fatalf("POST sans htmx accepté: %d", c)
	}
	hx := map[string]string{"HX-Request": "true"}
	// La suppression se dit : la ligne disparaît, un message nomme la machine retirée.
	if c, body, _ := get(t, h, "POST", "/nodes/vps2/remove", hx); c != 200 || strings.Contains(body, "/nodes/vps2/") || !strings.Contains(body, "vps2 retirée") {
		t.Fatalf("suppression %d:\n%s", c, body)
	}
	if _, body, _ := get(t, h, "GET", "/nodes", nil); strings.Contains(body, "retirée") {
		t.Fatalf("le message de suppression revient au rafraîchissement:\n%s", body)
	}
	if c, _, _ := get(t, h, "POST", "/nodes/vps2/remove", hx); c != 404 {
		t.Fatalf("seconde suppression: %d", c)
	}
}
