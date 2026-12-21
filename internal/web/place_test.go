package web

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/where"
)

// podPlace : Argonis lancé par le chart, release argonis-prod dans l'espace plateforme.
var podPlace = where.Place{Kind: where.Pod, Namespace: "plateforme", Release: "argonis-prod"}

// hostAdvice : ce qu'un conseil d'administration d'Argonis ne dit jamais dans un pod. Les
// gestes des machines suivies (sudo apt upgrade sur un nœud) restent des commandes de ces
// machines : seules comptent les phrases qui administrent Argonis lui-même.
var hostAdvice = regexp.MustCompile(`sudo argonis|sudo -u argonis|systemctl[^<]{0,40}argonis|journalctl -u argonis|/etc/argonis|ssh -L|Caddyfile|Traefik|relancez sudo|argonis setup`)

// Dans un pod (chart Helm), chaque page parle helm et kubectl : aucune ne propose sudo,
// systemctl, /etc/argonis ni tunnel SSH pour administrer Argonis.
func TestPagesInPod(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	srv.Place, srv.NoSelfUpdate, srv.Listen = podPlace, true, "0.0.0.0:8484"
	h := srv.Handler()
	pages := []string{"/", "/projets", "/failles", "/correctifs", "/intrusions", "/historique", "/veille", "/connexion", "/connexion?refuse=1"}
	for _, s := range sections {
		pages = append(pages, "/parametres?tab="+s.ID)
	}
	for _, p := range pages {
		// Depuis Internet en clair : la page Accès déplie ses marches à suivre.
		req := httptest.NewRequestWithContext(t.Context(), "GET", p, nil)
		req.RemoteAddr = "203.0.113.9:4321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if rec.Code != 200 {
			t.Errorf("%s : %d", p, rec.Code)
		}
		for _, m := range hostAdvice.FindAllStringIndex(body, -1) {
			t.Errorf("%s : conseil d'hôte « %s »", p, body[max(0, m[0]-80):min(len(body), m[1]+40)])
		}
	}
	// Dashboard fermé (écoute réseau, aucune passkey) : la page de connexion dit où émettre
	// le premier code.
	srv.Locked = true
	req := httptest.NewRequestWithContext(t.Context(), "GET", "http://localhost:8484/connexion", nil) // par kubectl port-forward
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	login := rec.Body.String()
	if m := hostAdvice.FindString(login); m != "" || !strings.Contains(login, "kubectl -n plateforme exec deploy/argonis-prod -c web -- argonis passkey add") {
		t.Errorf("connexion : %q, ou la commande kubectl absente", m)
	}
	srv.Locked = false
	_, acces, _ := get(t, h, "GET", "/parametres?tab="+sectionAccess, nil)
	for _, want := range []string{
		"kubectl -n plateforme exec deploy/argonis-prod -c web -- argonis passkey add",
		"helm upgrade argonis-prod " + where.Chart + " -n plateforme --reuse-values --set ingress.enabled=true",
		"--set &#39;ingress.tls[0].hosts[0]=",
		"kubectl -n plateforme port-forward svc/argonis-prod 8484",
	} {
		if !strings.Contains(acces, want) {
			t.Errorf("Accès : %q absent", want)
		}
	}
	_, version, _ := get(t, h, "GET", "/parametres?tab=updates", nil)
	if strings.Contains(version, "Installer automatiquement") || !strings.Contains(version, "Flux") {
		t.Errorf("Version d'Argonis : l'interrupteur sans effet reste, ou Flux n'est pas dit")
	}
}

// Le collecteur ne tourne plus : dans un pod, son journal et son redémarrage passent par kubectl.
func TestSilentCollectorInPod(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	srv.Place = podPlace
	var b strings.Builder
	d := overviewData{Tab: "overview", Version: "test", Now: time.Now(), Silent: []store.Node{{Name: "prod", Role: store.RolePrimary, LastSeen: time.Now().Add(-2 * time.Hour)}}}
	if err := srv.pages["index"].ExecuteTemplate(&b, "layout", d); err != nil {
		t.Fatal(err)
	}
	if m := hostAdvice.FindString(b.String()); m != "" || !strings.Contains(b.String(), "kubectl -n plateforme rollout restart deploy/argonis-prod") ||
		!strings.Contains(b.String(), "kubectl -n plateforme logs deploy/argonis-prod -c collector") {
		t.Errorf("collecteur muet : %q, ou kubectl absent", m)
	}
}
