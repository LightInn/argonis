package web

import (
	"cmp"
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

var lazyKind = regexp.MustCompile(`hx-get="(` + regexp.QuoteMeta(pathKind) + `\?[^"]+)"`)

// realPlan : un plan de 120 gestes de la forme de celui d'un vrai principal. 8 urgents ; des
// reconstructions dont 14 « Recompiler avec Go 1.26.12 », 4 « Go 1.26.9 » et 3 « esbuild »
// (les seuls doublons de titre) ; des dépendances directes et indirectes et des images, dont une
// part ne corrige que du bruit ; trois bases sans sauvegarde et Argonis en retard, rangés en
// dernier par le tri du plan.
func realPlan() store.ActionPlan {
	var as []store.Action
	add := func(kind, title, project string, urgent bool, relevant, fixes, prio int) {
		as = append(as, store.Action{
			ID: fmt.Sprintf("%s|%s|%d", kind, project, len(as)), Kind: kind, Title: title, Project: project,
			Targets: []store.ActionTarget{{ID: "n/" + project, Name: project + "-web"}},
			Urgent:  urgent, Relevant: relevant, Fixes: fixes, Priority: prio,
		})
	}
	proj := func(i int) string { return fmt.Sprintf("app%02d", i%40) }
	for i := range 8 {
		kind := []string{store.ActImage, store.ActImage, store.ActDep, store.ActHost, store.ActImage, store.ActDep, store.ActRebuild, store.ActImage}[i]
		add(kind, fmt.Sprintf("Geste urgent %d", i), proj(i), true, 3, 6, 90-i)
	}
	for i := range 31 {
		title := fmt.Sprintf("Reconstruire %s sur une base à jour", proj(i))
		switch {
		case i < 14:
			title = "Recompiler avec Go 1.26.12"
		case i < 18:
			title = "Recompiler avec Go 1.26.9"
		case i < 21:
			title = "Mettre à jour esbuild"
		}
		// Plusieurs images par projet : moins de projets que de reconstructions.
		add(store.ActRebuild, title, proj(i%6), false, map[bool]int{true: 0, false: 2}[i >= 25], 7, 60-i)
	}
	for i := range 34 {
		add(store.ActDeps, "Rafraîchir le lockfile de "+proj(i+3), proj(i+3), false, map[bool]int{true: 0, false: 1}[i >= 27], 5, 55-i)
	}
	for i := range 30 {
		add(store.ActDep, fmt.Sprintf("Monter lib%d", i), proj(i+5), false, map[bool]int{true: 0, false: 1}[i >= 26], 2, 50-i)
	}
	for i := range 13 {
		add(store.ActImage, fmt.Sprintf("Passer img%d à une version plus récente", i), proj(i+7), false, map[bool]int{true: 0, false: 4}[i >= 10], 9, 45-i)
	}
	for i := range 3 {
		add(store.ActBackup, fmt.Sprintf("Programmer une sauvegarde de db%d", i), proj(i+11), false, 0, 0, 30)
	}
	add(store.ActArgonis, "Mettre Argonis à jour sur 2 machines", "", false, 0, 0, 20)
	// Le tri du plan (store.Actions) : urgents, puis ce qui corrige une faille qui vous concerne,
	// puis par priorité.
	slices.SortStableFunc(as, func(p, q store.Action) int {
		return cmp.Or(boolCmp(q.Urgent, p.Urgent), boolCmp(q.Relevant > 0, p.Relevant > 0), cmp.Compare(q.Priority, p.Priority))
	})
	p := store.ActionPlan{Actions: as}
	for _, a := range as {
		if a.Urgent {
			p.Urgent++
		}
	}
	return p
}

func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func groupsN(gs []kindGroup) int {
	n := 0
	for _, g := range gs {
		n += g.N
		if len(g.IDs) != g.N || gestes(g.Rows) != g.N {
			panic(fmt.Sprintf("pli %s : %d gestes, %d ancres, %d dans ses lignes", g.Kind, g.N, len(g.IDs), gestes(g.Rows)))
		}
	}
	return n
}

// À cent gestes, À faire reste une page courte sans rien cacher : l'entretien a sa bande, la
// traîne de « Ensuite » se replie par genre, et les comptes (en-tête, onglets, plis) disent tous
// des gestes, les mêmes.
func TestRealPlanFolds(t *testing.T) {
	plan := realPlan()
	if plan.Todo() != 120 {
		t.Fatalf("%d gestes, attendu 120", plan.Todo())
	}
	d := correctifsData{Plan: plan}
	d.arrange()

	tabs := 0
	for _, k := range d.Kinds {
		tabs += k.N
	}
	if tabs != plan.Todo() {
		t.Errorf("onglets : %d gestes, l'en-tête en dit %d", tabs, plan.Todo())
	}
	if got := gestes(d.Now) + d.UpkeepN + d.LaterN + len(d.Ready); got != plan.Todo() {
		t.Errorf("parts : %d gestes, l'en-tête en dit %d", got, plan.Todo())
	}
	if got := gestes(d.Later) + groupsN(d.LaterKinds); got != d.LaterN {
		t.Errorf("Ensuite : lignes et plis font %d gestes, le titre en dit %d", got, d.LaterN)
	}
	if got := gestes(d.Upkeep) + groupsN(d.UpkeepKinds); got != d.UpkeepN {
		t.Errorf("Entretien : lignes et plis font %d gestes, le titre en dit %d", got, d.UpkeepN)
	}

	// Les gestes d'entretien ne sont plus en fin de liste : une bande, une ligne par genre
	// au-delà de cinq, les sauvegardes absentes nommées.
	if len(d.Upkeep) != 0 || len(d.UpkeepKinds) == 0 {
		t.Fatalf("entretien : %d lignes, %d genres ; attendu une ligne par genre", len(d.Upkeep), len(d.UpkeepKinds))
	}
	texts := make([]string, 0, len(d.UpkeepKinds))
	for _, g := range d.UpkeepKinds {
		texts = append(texts, g.Text())
	}
	// Ce qui ne vient d'aucune faille d'abord : une base sans sauvegarde avant du bruit.
	if len(texts) < 2 || texts[0] != "3 bases sans sauvegarde trouvée" || texts[1] != "1 Argonis à mettre à jour" {
		t.Errorf("entretien : %q", texts)
	}

	// « Ensuite » : huit lignes, puis une ligne par genre.
	if len(d.Later) != laterShown {
		t.Errorf("Ensuite : %d lignes montrées, attendu %d", len(d.Later), laterShown)
	}
	kinds := map[string]bool{}
	for _, g := range d.LaterKinds {
		if kinds[g.Kind] {
			t.Errorf("Ensuite : deux plis %s", g.Kind)
		}
		kinds[g.Kind] = true
		if !strings.HasPrefix(g.Lazy, pathKind+"?") || !strings.Contains(g.Lazy, "g="+g.Kind) {
			t.Errorf("pli %s : adresse %q", g.Kind, g.Lazy)
		}
	}
	var rebuild kindGroup
	for _, g := range d.LaterKinds {
		if g.Kind == store.ActRebuild {
			rebuild = g
		}
	}
	// Les 21 reconstructions qui se ressemblent tiennent en 3 lignes, mais le pli compte les
	// gestes.
	if !regexp.MustCompile(`^\d+ reconstructions sur une base à jour · \d+ projets · jusqu'à 7 corrigées par geste$`).MatchString(rebuild.Text()) || rebuild.N <= len(rebuild.Rows) {
		t.Errorf("pli des reconstructions : %q, %d gestes en %d lignes", rebuild.Text(), rebuild.N, len(rebuild.Rows))
	}

	// Un pli ne dit jamais plus de failles qu'un geste n'en corrige : une somme compterait la même
	// faille projet après projet et dépasserait le total de l'en-tête.
	most := 0
	for _, a := range plan.Actions {
		most = max(most, a.Fixes)
	}
	for _, g := range append(d.LaterKinds, d.UpkeepKinds...) {
		var n int
		if m := regexp.MustCompile(`\d+`).FindString(strings.TrimPrefix(g.Gain, "jusqu'à ")); m != "" {
			_, _ = fmt.Sscan(m, &n)
		}
		if n > most {
			t.Errorf("pli %s : %q, plus que le meilleur geste (%d)", g.Kind, g.Gain, most)
		}
	}

	// Filtrée sur un genre, la page le montre entier, sans pli.
	f := newCorrectifs(plan, url.Values{"kind": {store.ActRebuild}})
	f.arrange()
	if f.LaterKinds != nil || f.UpkeepKinds != nil {
		t.Error("?kind= : des plis")
	}
	want := 0
	for _, k := range f.Kinds {
		if k.Kind == store.ActRebuild {
			want = k.N
		}
	}
	if got := gestes(f.Now) + gestes(f.Upkeep) + gestes(f.Later); got != want {
		t.Errorf("?kind=rebuild : %d gestes en lignes, l'onglet en dit %d", got, want)
	}

	// L'Aperçu suit la même règle, en plus court : ses genres mènent à la page du genre.
	ov := overviewData{Plan: plan}
	ov.sortActions()
	if ov.Useful+ov.UpkeepN != plan.Todo() || ov.UpkeepN != d.UpkeepN || ov.LaterN != d.LaterN {
		t.Errorf("aperçu : %d à faire + %d d'entretien, Ensuite %d ; À faire : %d d'entretien, Ensuite %d", ov.Useful, ov.UpkeepN, ov.LaterN, d.UpkeepN, d.LaterN)
	}
	if len(ov.Next) != overviewNext || gestes(ov.Next)+groupsN(ov.NextKinds) != ov.LaterN {
		t.Errorf("aperçu : %d lignes, genres et lignes font %d gestes sur %d", len(ov.Next), gestes(ov.Next)+groupsN(ov.NextKinds), ov.LaterN)
	}
	for _, g := range append(ov.NextKinds, ov.UpkeepKinds...) {
		if g.Href != "/correctifs?kind="+g.Kind || g.Lazy != "" {
			t.Errorf("aperçu, genre %s : %q %q", g.Kind, g.Href, g.Lazy)
		}
	}
	// Rendu : « Ensuite » avant « Entretien », comme sur À faire.
	srv, err := New(storetest.Open(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	ov.Tab, ov.Overview = "overview", store.Overview{Targets: []store.TargetSummary{{ID: "x"}}}
	rec := httptest.NewRecorder()
	srv.render(rec, "index", "layout", ov)
	if i, j := strings.Index(rec.Body.String(), ">Entretien <"), strings.Index(rec.Body.String(), ">Ensuite <"); rec.Code != http.StatusOK || i < 0 || j < 0 || i < j {
		t.Errorf("aperçu %d : l'entretien passe avant Ensuite", rec.Code)
	}
}

// La page rendue : une ligne de geste par geste montré, une ligne par pli, et l'ancre de chaque
// geste replié, pour qu'un lien depuis une faille ou l'historique ouvre son pli.
func TestRealPlanPage(t *testing.T) {
	srv, err := New(storetest.Open(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	d := correctifsData{Tab: "correctifs", Plan: realPlan(), Overview: store.Overview{Targets: []store.TargetSummary{{ID: "x"}}}}
	d.arrange()
	rec := httptest.NewRecorder()
	srv.render(rec, pageCorrectifs, "layout", d)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("%d\n%s", rec.Code, body)
	}
	rows := strings.Count(body, `<details class="act-row`)
	folds := strings.Count(body, `<details class="act-row kind-fold"`)
	if want := len(d.Now) + len(d.Upkeep) + len(d.Later) + len(d.UpkeepKinds) + len(d.LaterKinds); rows != want || folds != len(d.UpkeepKinds)+len(d.LaterKinds) {
		t.Errorf("%d lignes dont %d plis, attendu %d dont %d", rows, folds, want, len(d.UpkeepKinds)+len(d.LaterKinds))
	}
	if rows > 30 {
		t.Errorf("%d lignes pour 120 gestes : la page n'est pas tenable", rows)
	}
	for _, a := range d.Plan.Actions {
		if !strings.Contains(body, `id="`+anchor(a.ID)+`"`) {
			t.Errorf("geste %s : pas d'ancre sur la page", a.ID)
		}
	}
	for _, s := range []string{">Entretien <span class=\"cap\">24 gestes</span>", "3 bases sans sauvegarde trouvée", "la suite par genre", "Chargement des gestes…"} {
		if !strings.Contains(body, html.EscapeString(s)) && !strings.Contains(body, s) {
			t.Errorf("page : %q absent", s)
		}
	}
	// Un geste qui corrige une faille pertinente ne passe jamais sous l'entretien (QA 8).
	if i, j := strings.Index(body, ">Entretien <"), strings.Index(body, ">Ensuite <"); i < 0 || j < 0 || i < j {
		t.Error("l'entretien passe avant Ensuite")
	}
}

// Sur un parc réel de cent gestes (storetest.Work : 99), chaque pli charge ses gestes, chacun
// une fois sur la page et ses plis, et le détail d'un geste replié se charge comme les autres.
func TestWorkFoldsLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("parc de 600 cibles, ignoré avec -short")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "work.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := storetest.Seed(ctx, st, storetest.Work, 1); err != nil {
		t.Fatal(err)
	}
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/correctifs", nil)
	kinds := lazyKind.FindAllStringSubmatch(body, -1)
	if len(kinds) == 0 {
		t.Fatalf("%d gestes et aucun pli", plan.Todo())
	}
	var page strings.Builder
	page.WriteString(body)
	for _, m := range kinds {
		code, frag, _ := get(t, h, "GET", html.UnescapeString(m[1]), nil)
		if code != http.StatusOK || !strings.Contains(frag, `class="act-row`) || strings.Contains(frag, "<html") || strings.Contains(frag, "ont changé depuis") {
			t.Fatalf("pli %s : %d\n%s", m[1], code, frag)
		}
		page.WriteString(frag)
		// Le détail d'un geste du pli se charge depuis sa ligne.
		g := lazyGeste.FindStringSubmatch(frag)
		if g == nil {
			t.Fatalf("pli %s : aucun geste à déplier", m[1])
		}
		if code, det, _ := get(t, h, "GET", html.UnescapeString(g[1]), nil); code != http.StatusOK || !strings.Contains(det, `hx-post="/actions/recheck"`) {
			t.Fatalf("geste %s du pli : %d\n%s", g[1], code, det)
		}
	}
	for _, a := range plan.Actions {
		if a.Decided() {
			continue
		}
		if n := strings.Count(page.String(), `id="`+anchor(a.ID)+`"`) + strings.Count(page.String(), `id="ligne-`+anchor(a.ID)+`"`); n == 0 {
			t.Errorf("geste %s : ni sur la page ni dans un pli", a.ID)
		}
	}
	if _, frag, _ := get(t, h, "GET", pathKind+"?part=later&g=inconnu", nil); !strings.Contains(frag, "ont changé depuis") {
		t.Error("pli disparu : pas d'avis")
	}
	if !readerRoutes["GET "+pathKind] {
		t.Error("les plis de À faire sont fermés aux sessions de lecture")
	}
	// ?kind= : tout le genre, sans pli.
	_, img, _ := get(t, h, "GET", "/correctifs?kind=image", nil)
	if lazyKind.MatchString(img) {
		t.Error("?kind=image : des plis")
	}
	n := 0
	for _, a := range plan.Actions {
		if a.Kind == store.ActImage && !a.Decided() && !a.ReadyToMerge() {
			n++
		}
	}
	if got := strings.Count(img, `<details class="act-row`); got == 0 || got > n {
		t.Errorf("?kind=image : %d lignes pour %d gestes", got, n)
	}
}
