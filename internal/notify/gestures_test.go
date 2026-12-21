package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// capture remplace la destination du notifieur par une qui garde le texte de chaque message.
func capture(t *testing.T, e *noiseEnv) *[]string {
	t.Helper()
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var b struct {
			Text string `json:"text"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &b)
		got = append(got, b.Text)
	}))
	t.Cleanup(srv.Close)
	hooks, err := ParseHooks("json:" + srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	e.n.Hooks = hooks
	return &got
}

// bigImage : une cible exposée dont l'image porte n paquets npm vulnérables, tous corrigés par
// le même geste (ses dépendances npm). Les failles first… first+n-1 ; kev : la première est exploitée.
func bigImage(e *noiseEnv, first, n int, kev bool) {
	ctx := context.Background()
	var pkgs []store.Pkg
	for i := range first + n {
		pkgs = append(pkgs, store.Pkg{Ecosystem: "npm", Name: fmt.Sprintf("p%d", i), Version: "1.0.0"})
	}
	e.must(e.st.ReplacePackages(ctx, "image:shop", pkgs, ""))
	e.must(e.st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:shop", CoolifyGit: "moi/shop", CoolifyFQDN: "https://shop.exemple.org"}}, ""))
	for i := first; i < first+n; i++ {
		id := fmt.Sprintf("GHSA-%03d", i)
		e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: id, Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-" + id}}))
		e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: fmt.Sprintf("p%d", i), Version: "1.0.0"}, []store.PkgVuln{{VulnID: id, Fixed: "1.0.1"}}))
	}
	if kev {
		e.kevs = append(e.kevs, intel.KEV{CVE: fmt.Sprintf("CVE-GHSA-%03d", first)})
		e.must(e.st.ReplaceKEV(ctx, e.kevs))
	}
}

// La même faille sur vingt cibles : une seule alerte, qui nomme les cibles.
func TestOneVulnOnTwentyTargetsIsOneAlert(t *testing.T) {
	e := newNoiseEnv(t)
	got := capture(t, e)
	for i := range 20 {
		e.add(fmt.Sprintf("app%02d", i), "vite", "GHSA-v", true, true, "5.1")
	}
	e.must(e.n.Run(context.Background()))
	if len(*got) != 1 {
		t.Fatalf("%d messages", len(*got))
	}
	if blocks := strings.Count((*got)[0], "ARGONIS ["); blocks != 1 || !strings.Contains((*got)[0], "+18") {
		t.Fatalf("une alerte pour la faille, avec ses vingt cibles :\n%s", (*got)[0])
	}
}

// Un geste qui corrige cent failles : un seul message, une seule alerte, au format des alertes.
func TestGestureFixingAHundredIsOneAlert(t *testing.T) {
	e := newNoiseEnv(t)
	got := capture(t, e)
	bigImage(e, 0, 100, true)
	e.must(e.n.Run(context.Background()))
	if len(*got) != 1 {
		t.Fatalf("%d messages", len(*got))
	}
	msg := (*got)[0]
	lines := strings.Split(msg, "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "ARGONIS [9.8/10] #") || !strings.HasSuffix(lines[0], " - shop") ||
		!strings.Contains(lines[1], "corrige 100 failles nouvelles, dont GHSA-000 (exploitée)") || strings.Contains(msg, "autres alertes") {
		t.Fatalf("une alerte pour le geste :\n%s", msg)
	}
}

// Un geste déjà annoncé n'est pas réannoncé quand une faille de plus s'y ajoute ; il l'est
// quand elle le rend plus pressant (exploitée en vrai), et de nouveau une fois fait puis revenu.
func TestAnnouncedGestureIsNotRepeated(t *testing.T) {
	e := newNoiseEnv(t)
	got := capture(t, e)
	ctx := context.Background()
	bigImage(e, 0, 3, false)
	e.must(e.n.Run(ctx))
	if len(*got) != 1 {
		t.Fatalf("premier message : %d", len(*got))
	}
	e.now = e.now.Add(25 * time.Hour) // hors de la limite d'un message par jour
	bigImage(e, 3, 1, false)
	e.must(e.n.Run(ctx))
	if len(*got) != 1 {
		t.Fatalf("geste réannoncé pour une faille de plus au même niveau :\n%s", (*got)[len(*got)-1])
	}
	e.must(e.n.Run(ctx))
	if len(*got) != 1 {
		t.Fatal("la faille absorbée doit être notée : rien à la seconde analyse")
	}

	e.now = e.now.Add(25 * time.Hour)
	bigImage(e, 4, 1, true) // exploitée en vrai : le geste devient urgent
	e.must(e.n.Run(ctx))
	if len(*got) != 2 || !strings.Contains((*got)[1], "GHSA-004") {
		t.Fatalf("un geste devenu plus pressant est réannoncé : %q", *got)
	}

	// Fait (plus de paquet vulnérable), puis revenu : il est de nouveau annoncé.
	e.must(e.st.ReplacePackages(ctx, "image:shop", nil, ""))
	e.must(e.n.Run(ctx))
	if known, _ := e.st.GesturesNotified(ctx, e.n.Hooks[0].ID()); len(known) != 0 {
		t.Fatalf("un geste fait est oublié : %v", known)
	}
}

// Trois projets sur la même image de base : leurs reconstructions ne font qu'un geste, et leurs
// failles nouvelles une seule alerte, sous ce geste.
func TestSameBaseRebuildsAreOneAlert(t *testing.T) {
	e := newNoiseEnv(t)
	got := capture(t, e)
	ctx := context.Background()
	var targets []store.Target
	for _, p := range []string{"qg", "studio", "tutor"} {
		e.must(e.st.ReplacePackages(ctx, "image:"+p, []store.Pkg{
			{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"},
		}, ""))
		targets = append(targets, store.Target{
			ID: "vps1/container:" + p, Kind: "container", Name: p, Source: "image:" + p,
			CoolifyGit: "moi/" + p, CoolifyFQDN: "https://" + p + ".exemple.org",
		})
	}
	e.must(e.st.SyncTargets(ctx, "vps1", targets, ""))
	var fixes []store.PkgVuln
	for _, id := range []string{"DEBIAN-1", "DEBIAN-2"} {
		e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: id, Severity: "CRITICAL", Score: 9.8}))
		fixes = append(fixes, store.PkgVuln{VulnID: id, Fixed: "3.0.2"})
	}
	e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, fixes))
	e.must(e.n.Run(ctx))
	if len(*got) != 1 || strings.Count((*got)[0], "ARGONIS [") != 1 || !strings.Contains((*got)[0], "Reconstruire 3 projets sur une base Debian à jour : corrige 2 failles nouvelles") {
		t.Fatalf("une alerte pour le geste commun :\n%s", strings.Join(*got, "\n---\n"))
	}
}

// Un geste décidé (risque accepté) n'est pas annoncé pour une faille de plus au même niveau ; il
// l'est quand elle le rend plus pressant (exploitée en vrai), la décision tombant d'elle-même.
func TestDecidedGestureStaysQuiet(t *testing.T) {
	e := newNoiseEnv(t)
	got := capture(t, e)
	ctx := context.Background()
	bigImage(e, 0, 3, false)
	plan, err := e.st.Actions(ctx, "", "")
	e.must(err)
	if len(plan.Actions) != 1 {
		t.Fatalf("un geste attendu : %+v", plan.Actions)
	}
	_, err = e.st.SetActionDecision(ctx, plan.Actions[0].ID, store.StatusAccepted, "boutique fermée jusqu'en janvier", time.Time{})
	e.must(err)
	e.must(e.n.Run(ctx))
	if len(*got) != 0 {
		t.Fatalf("geste décidé annoncé :\n%s", strings.Join(*got, "\n---\n"))
	}
	e.now = e.now.Add(25 * time.Hour)
	bigImage(e, 3, 1, true)
	e.must(e.n.Run(ctx))
	if len(*got) != 1 || !strings.Contains((*got)[0], "GHSA-003") {
		t.Fatalf("geste devenu plus pressant : %q", *got)
	}
}

// QA tour 8 : l'alerte d'un geste qui reconstruit vos images dit d'où elles le sont ; sans la
// place, le dépôt passe avant le titre, et la date de fin de support (dans le lien) tombe d'abord.
func TestRebuildAlertNamesRepo(t *testing.T) {
	a := &store.Action{
		Title:  "Migrer Alpine 3.20 vers Alpine 3.25 sur 2 images (plus suivie par la sécurité depuis avril 2026)",
		Builds: []store.ActionBuild{{Image: "api", Repo: "forge.exemple.fr/paiement/api", Labeled: true}, {Image: "worker"}},
	}
	got := gestureSummary(a, nil, 3, "CVE-1")
	want := "Migrer Alpine 3.20 vers Alpine 3.25 sur 2 images : corrige 3 failles nouvelles, dont CVE-1. À reconstruire par vous : dépôt forge.exemple.fr/paiement/api."
	if got != want {
		t.Errorf("résumé :\n%s\nattendu\n%s", got, want)
	}
	a.Builds[1] = store.ActionBuild{Image: "worker", Repo: "forge.exemple.fr/paiement/un-nom-de-depot-vraiment-tres-long-pour-un-telephone", Labeled: true}
	got = gestureSummary(a, nil, 3, "CVE-2026-1234")
	if !strings.HasPrefix(got, "À reconstruire par vous : dépôts forge.exemple.fr/paiement/api, forge.exemple.fr/paiement/un-nom") || !strings.HasSuffix(got, " : corrige 3 failles nouvelles, dont CVE-2026-1234.") {
		t.Errorf("résumé trop long : le dépôt d'abord : %s", got)
	}
	// Un dépôt de Coolify (sans étiquette) ne change pas le résumé.
	a.Builds = []store.ActionBuild{{Image: "blog", Repo: "github.com/moi/blog"}}
	if got := gestureSummary(a, nil, 3, "X"); !strings.HasPrefix(got, "Migrer Alpine 3.20 vers Alpine 3.25 sur 2 images (plus suivie") {
		t.Errorf("sans étiquette : %s", got)
	}
}
