package web

import (
	"context"
	"html"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Les filtres de la page sont des vues : chaque onglet dit combien de failles il montre, et la
// page qu'il ouvre en compte autant.
func TestFaillesPresets(t *testing.T) {
	st := seed(t)
	seedNoise(t, st)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/failles", nil)
	tabs := regexp.MustCompile(`<a href="([^"]*)"[^>]*>([^<]+) <span class="n">(\d+)</span></a>`).FindAllStringSubmatch(body, -1)
	if len(tabs) != presetCount {
		t.Fatalf("%d onglets, attendu %d :\n%s", len(tabs), presetCount, body)
	}
	seen := 0
	for _, tab := range tabs {
		href, label, want := html.UnescapeString(tab[1]), tab[2], tab[3]
		if label == "Bruit" {
			continue // la vue du bruit range des constats par paquet
		}
		_, page, _ := get(t, h, "GET", href, nil)
		got := "0"
		if m := regexp.MustCompile(`<h1 id="hero-title"><em>(\d+)</em>`).FindStringSubmatch(page); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("onglet %s : %s annoncées, %s sur la page %s", label, want, got, href)
		}
		if want != "0" {
			seen++
		}
	}
	if seen < 3 {
		t.Errorf("jeu trop pauvre pour vérifier les comptes : %d onglets non vides", seen)
	}
}

// Une règle ajoutée par le menu filtre la liste, s'affiche en puce et s'écrit en adresse propre.
func TestFaillesFilterRules(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	const cve = `href="/vulns/GHSA-aaaa-bbbb-cccc"`
	for query, listed := range map[string]bool{
		"f=paquet:contient:LODA":               true,
		"f=paquet:contient:openssl":            false,
		"f=exploitee:sauf:oui&tri=paquet":      true,
		"f=score:min:9,9":                      false,
		"ajout=paquet&op=contient&v=lodash":    true,
		"f=paquet:contient:x\"><script>&tri=x": false,
	} {
		code, body, _ := get(t, h, "GET", "/failles?"+strings.ReplaceAll(query, "\"><script>", "%22%3E%3Cscript%3E"), nil)
		if code != 200 || strings.Contains(body, cve) != listed {
			t.Errorf("%s : code %d, faille listée : %v", query, code, !listed)
		}
		if strings.Contains(body, `"><script>`) {
			t.Errorf("%s : saisie recopiée sans échappement", query)
		}
	}
	_, body, _ := get(t, h, "GET", "/failles?f=paquet:contient:lodash&inconnu=1&dossier=", nil)
	if !strings.Contains(body, `class="dg-chip"><span>Paquet</span>`) || strings.Contains(body, "inconnu=1") {
		t.Errorf("puce absente ou paramètre inconnu recopié :\n%s", body)
	}
	_, added, hdr := get(t, h, "GET", "/failles?ajout=paquet&op=contient&v=lodash&q=", map[string]string{"HX-Request": "true"})
	if !strings.Contains(added, `class="dg-chip"><span>Paquet</span>`) {
		t.Errorf("la règle ajoutée n'a pas de puce :\n%s", added)
	}
	if got := hdr.Get("HX-Push-Url"); got != "/failles?f=paquet%3Acontient%3Alodash" {
		t.Errorf("adresse de la vue : %q", got)
	}
}

// La fiche d'une faille porte son CVE en titre, dit si l'on est concerné et mène au geste.
func TestVulnVerdict(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/vulns/GHSA-aaaa-bbbb-cccc", nil)
	for _, want := range []string{`<h1 class="mono">CVE-2026-1111</h1>`, "aussi <code>GHSA-aaaa-bbbb-cccc</code>", "Vous concerne</b> sur 1 cible", `href="/correctifs#`} {
		if !strings.Contains(body, want) {
			t.Errorf("fiche sans %q", want)
		}
	}
}

// « Corrigée par » ne cite que les gestes qui corrigent, même si le plan met une atténuation
// urgente en tête ; l'atténuation ne se dit qu'à défaut.
func TestVerdictGestesSkipMitigation(t *testing.T) {
	mit := store.Action{
		ID: "mit", Kind: store.ActMitigate, Title: "Réduire l'exposition d'app-010 en attendant un correctif",
		Vulns: []string{"CVE-1"}, Targets: []store.ActionTarget{{ID: "a"}, {ID: "b"}},
	}
	fix := store.Action{ID: "fix", Kind: store.ActDeps, Title: "Mettre à jour les dépendances npm d'app", Project: "Projet 2", Vulns: []string{"CVE-1"}}
	var v vulnVerdict
	v.gestes([]store.Action{mit, fix}, "CVE-1")
	if len(v.Gestes) != 1 || v.Gestes[0].ID != "fix" || v.Gestes[0].Label != "Mettre à jour les dépendances npm d'app (Projet 2)" || v.Mitigate != nil {
		t.Fatalf("correctifs d'abord, sans l'atténuation : %+v", v)
	}
	// Fermer une base à Internet ne corrige rien non plus.
	v = vulnVerdict{}
	v.gestes([]store.Action{{ID: "exp", Kind: store.ActExpose, Title: "Fermer PostgreSQL à Internet sur db2", Vulns: []string{"CVE-1"}}, fix}, "CVE-1")
	if len(v.Gestes) != 1 || v.Gestes[0].ID != "fix" {
		t.Fatalf("« Fermer … à Internet » cité comme correctif : %+v", v)
	}
	v = vulnVerdict{}
	v.gestes([]store.Action{mit}, "CVE-1")
	if len(v.Gestes) != 0 || v.Mitigate == nil || v.Shielded != 2 || v.Mitigate.Label != mit.Title {
		t.Fatalf("à défaut, l'atténuation, sans répéter la cible : %+v", v)
	}
}

// Un geste qui ne corrige aucune faille (fermer une base à Internet) dit ce qu'il fait, pas
// « 0 corrigée » ni « N failles, N après ».
func TestGestureWithoutFixSaysWhatItDoes(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "host:db2", []store.Pkg{{Ecosystem: "Debian:12", Name: "bash", Version: "5.2"}}, ""))
	must(st.SyncTargets(ctx, "db2", []store.Target{{ID: "db2/host", Kind: store.KindHost, Name: "db2", Source: "host:db2"}}, ""))
	must(st.ReplaceServices(ctx, "db2/host", []report.Service{
		{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"}},
	}))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, srv.Handler(), "GET", "/correctifs", nil)
	if !strings.Contains(body, "Fermer PostgreSQL à Internet") || !strings.Contains(body, "accès à fermer") {
		t.Fatalf("geste de la base ouverte sans « accès à fermer » :\n%s", body)
	}
	if strings.Contains(body, "0 corrigée") || strings.Contains(body, ", 0 après") {
		t.Error("un geste qui ne corrige rien ne dit pas « 0 corrigée »")
	}
}

// Les vues de « À faire » : chaque onglet ne montre que sa partie, la recherche et les filtres
// retirent le reste, et le détail d'une ligne filtrée se retrouve.
func TestCorrectifsViews(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, all, _ := get(t, h, "GET", "/correctifs", nil)
	rows := strings.Count(all, `class="frow act-row`)
	if rows == 0 {
		t.Fatalf("aucun geste sur le jeu de test :\n%s", all)
	}
	shown := 0
	for _, v := range actionViews[1:] {
		code, body, _ := get(t, h, "GET", "/correctifs?vue="+v.key, nil)
		if code != 200 || !strings.Contains(body, `class="on" aria-current="true">`+v.label+" ") {
			t.Errorf("vue %s : code %d, onglet non allumé", v.key, code)
		}
		if v.key != viewReady {
			shown += strings.Count(body, `class="frow act-row`)
		}
	}
	if shown != rows {
		t.Errorf("les vues montrent %d lignes, la page en a %d", shown, rows)
	}
	_, none, _ := get(t, h, "GET", "/correctifs?q=introuvable-xyz", nil)
	if strings.Contains(none, `class="frow act-row`) || !strings.Contains(none, "Aucun geste ne correspond.") {
		t.Errorf("recherche sans résultat :\n%s", none)
	}
	_, byPkg, _ := get(t, h, "GET", "/correctifs?f=paquet:contient:lodash", nil)
	lazy := regexp.MustCompile(`hx-get="(/correctifs/geste\?[^"]+)"`).FindStringSubmatch(byPkg)
	if lazy == nil {
		t.Fatalf("aucun détail à charger :\n%s", byPkg)
	}
	if _, detail, _ := get(t, h, "GET", html.UnescapeString(lazy[1]), map[string]string{"HX-Request": "true"}); strings.Contains(detail, "a changé depuis") {
		t.Errorf("détail d'une ligne filtrée perdu : %s", lazy[1])
	}
}

// Projets : le tableau des cibles par défaut ; les groupes sont un autre affichage, qu'une
// recherche, un filtre ou un tri quittent pour le tableau.
func TestProjetsFlat(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, groups, _ := get(t, h, "GET", "/projets?vue=groupes", nil)
	if strings.Contains(groups, `class="tg-row"`) || strings.Contains(groups, `class="dg-tabs"`) {
		t.Errorf("groupes : ni tableau ni vues de tableau attendus")
	}
	_, flat, _ := get(t, h, "GET", "/projets", nil)
	n := strings.Count(flat, `class="tg-row"`)
	if n == 0 || !strings.Contains(flat, `Toutes les cibles <span class="n">`+strconv.Itoa(n)+`</span>`) {
		t.Errorf("%d lignes, l'onglet en annonce un autre nombre :\n%s", n, flat)
	}
	for _, query := range []string{"q=introuvable-xyz", "f=cible:contient:introuvable-xyz"} {
		_, none, _ := get(t, h, "GET", "/projets?"+query, nil)
		if strings.Contains(none, `class="tg-row"`) || !strings.Contains(none, "Aucune cible ne correspond.") {
			t.Errorf("%s : aucune ligne attendue", query)
		}
	}
}

// Versions : la recherche et les vues ne laissent que les montées demandées.
func TestBumpsFilters(t *testing.T) {
	st := seed(t)
	if err := st.ReplaceBumps(context.Background(), "infra", []store.Bump{
		{ID: "b1", Scope: "infra", Repo: "infra", File: "a/redis.yaml", Kind: "image", Name: "redis", Current: "7", Latest: "8", Type: "major"},
		{ID: "b2", Scope: "infra", Repo: "infra", File: "a/nginx.yaml", Kind: "image", Name: "nginx", Current: "1.1", Latest: "1.2", Type: "minor"},
	}); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for query, want := range map[string][2]bool{
		"": {true, true}, "vue=major": {true, false}, "q=ngin": {false, true}, "f=composant:contient:redis": {true, false}, "q=introuvable": {false, false},
	} {
		_, body, _ := get(t, h, "GET", "/bumps?"+query, nil)
		if got := [2]bool{strings.Contains(body, "<code>redis</code>"), strings.Contains(body, "<code>nginx</code>")}; got != want {
			t.Errorf("%q : redis, nginx listés : %v, attendu %v", query, got, want)
		}
	}
}

// Le fichier exporté suit les règles de la liste, pas seulement ses paramètres.
func TestExportFollowsRules(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, page, _ := get(t, h, "GET", "/failles?f=paquet:contient:openssl", nil)
	link := regexp.MustCompile(`href="(/failles/export\?[^"]*format=json[^"]*)"`).FindStringSubmatch(page)
	if len(link) != 2 || !strings.Contains(link[1], "openssl") {
		t.Fatalf("l'export ne reprend pas la règle : %v", link)
	}
	for url, want := range map[string]bool{
		html.UnescapeString(link[1]):                         false,
		"/failles/export?format=json&f=paquet:contient:loda": true,
	} {
		if _, body, _ := get(t, h, "GET", url, nil); strings.Contains(body, "GHSA-aaaa-bbbb-cccc") != want {
			t.Errorf("%s : faille dans le fichier : %v\n%s", url, !want, body)
		}
	}
}

// Une restriction venue de l'adresse (lien d'alerte, favori d'avant) se voit et s'efface.
func TestAddressFiltersShow(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/failles?kev=1&since=1", nil)
	for _, want := range []string{`<span>Exploitée en vrai</span>`, `<span>Vue depuis (jours)</span>`, `class="dg-clear" href="/failles"`} {
		if !strings.Contains(body, want) {
			t.Errorf("kev et since : %q absent", want)
		}
	}
	// Un preset est un jeu de règles : elles se voient en puces, la pertinence implicite comprise.
	_, body, _ = get(t, h, "GET", "/failles?f=exploitee:est:oui", nil)
	for _, want := range []string{`<span>Pertinence</span>`, `<span>Exploitée en vrai</span>`, `aria-current="true">Exploitées`} {
		if !strings.Contains(body, want) {
			t.Errorf("preset Exploitées : %q absent", want)
		}
	}
	// Retirer la pertinence, c'est demander tout.
	if !strings.Contains(body, `href="/failles?f=exploitee%3Aest%3Aoui&amp;relevance=all"`) {
		t.Error("la puce de pertinence doit mener à tout")
	}
	for _, query := range []string{"priority=haute", "relevance=unlikely", "target=host"} {
		_, body, _ = get(t, h, "GET", "/failles?"+query, nil)
		if !strings.Contains(body, `class="dg-chip"`) || !strings.Contains(body, `class="dg-clear" href="/failles"`) {
			t.Errorf("%s : ni puce, ni « Effacer » qui le retire", query)
		}
	}
	// La cible d'une adresse ancienne survit au tri et aux onglets.
	if _, body, _ = get(t, h, "GET", "/failles?target=host", nil); !strings.Contains(body, "target=host&amp;tri=") {
		t.Error("la cible disparaît des liens de tri")
	}
	if _, body, _ = get(t, h, "GET", "/projets?tri=-failles&q=x", nil); !strings.Contains(body, `<a href="/projets?vue=groupes">Groupes et machines</a>`) {
		t.Error("l'affichage en groupes doit quitter la recherche et le tri")
	}
}
