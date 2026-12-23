package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func post(t *testing.T, h http.Handler, path string, form url.Values, htmx bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if htmx {
		req.Header.Set("HX-Request", "true")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func TestTriageFromDashboard(t *testing.T) {
	st := seed(t)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	form := url.Values{"target": {"vps1/container:app123"}, "vuln": {"GHSA-aaaa-bbbb-cccc"}, "status": {"false_positive"}}

	if w := post(t, h, "/triage", form, false); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	w := post(t, h, "/triage", form, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Indiquez pourquoi") {
		t.Errorf("sans justification : %d %s", w.Code, w.Body.String())
	}
	// Une durée de report hors de 1 à 365 jours est refusée, pas remplacée par 30 jours (QA 6).
	bad := url.Values{"target": form["target"], "vuln": form["vuln"], "status": {"postponed"}, "note": {"plus tard"}, "days": {"-5"}}
	if w := post(t, h, "/triage", bad, true); w.Code != 200 || !strings.Contains(w.Body.String(), "Durée du report invalide") {
		t.Errorf("days=-5 : %d %s", w.Code, w.Body.String())
	}
	if fs, _ := st.Findings(context.Background(), store.FindingFilter{}); len(fs) != 1 {
		t.Errorf("rien ne doit être reporté : %d constats visibles", len(fs))
	}
	form.Set("note", "lodash <script> non chargé en production")
	w = post(t, h, "/triage", form, true)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "faux positif") || strings.Contains(w.Body.String(), "<script>") {
		t.Errorf("faux positif : %d %s", w.Code, w.Body.String())
	}
	fs, _ := st.Findings(context.Background(), store.FindingFilter{})
	if len(fs) != 0 {
		t.Errorf("faille toujours visible")
	}
	_, body, _ := get(t, h, "GET", "/failles?dismissed=1", nil)
	if !strings.Contains(body, "Prototype pollution") || !strings.Contains(body, "1 écartée") {
		t.Error("liste des écartées")
	}
	form.Set("status", "bidon")
	if w := post(t, h, "/triage", form, true); w.Code != http.StatusBadRequest {
		t.Errorf("statut inconnu : %d", w.Code)
	}

	w = post(t, h, "/targets/vps1%2Fcontainer:app123/criticality", url.Values{"criticality": {"critique"}}, true)
	if w.Code != http.StatusNoContent || w.Header().Get("HX-Refresh") != "true" {
		t.Errorf("criticité : %d", w.Code)
	}
	if c, _ := st.Criticality(context.Background(), "vps1/container:app123"); c != "critique" {
		t.Errorf("criticité enregistrée : %s", c)
	}
	if w := post(t, h, "/targets/vps1%2Fcontainer:app123/criticality", url.Values{"criticality": {"x"}}, true); w.Code != http.StatusBadRequest {
		t.Errorf("criticité invalide : %d", w.Code)
	}
}

// Une décision sur un geste entier depuis le dashboard : le geste passe dans « Décidés », replié,
// avec sa raison ; un risque accepté sans raison est refusé sous le formulaire.
func TestActionDecisionFromDashboard(t *testing.T) {
	st := seed(t)
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	plan, err := st.Actions(context.Background(), "", "")
	if err != nil || len(plan.Actions) == 0 {
		t.Fatalf("plan : %v %+v", err, plan)
	}
	id := plan.Actions[0].ID
	form := url.Values{"action": {id}, "status": {"accepted"}}
	if w := post(t, h, "/correctifs/decision", form, false); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	if w := post(t, h, "/correctifs/decision", form, true); w.Code != 200 || !strings.Contains(w.Body.String(), "Indiquez pourquoi") {
		t.Errorf("sans raison : %d %s", w.Code, w.Body.String())
	}
	if w := post(t, h, "/correctifs/decision", url.Values{"action": {id}, "status": {"postponed"}, "note": {"plus tard"}, "days": {"-5"}}, true); w.Code != 200 ||
		!strings.Contains(w.Body.String(), "Durée du report invalide") {
		t.Errorf("days=-5 : %d %s", w.Code, w.Body.String())
	}
	if p, _ := st.Actions(context.Background(), "", ""); p.Decided != 0 {
		t.Error("days=-5 : rien ne doit être décidé")
	}
	form.Set("note", "machine de démonstration <b>isolée</b>")
	if w := post(t, h, "/correctifs/decision", form, true); w.Code != http.StatusNoContent || w.Header().Get("HX-Refresh") != "true" {
		t.Errorf("décision : %d %s", w.Code, w.Body.String())
	}
	body := getGestes(t, h, "/correctifs")
	i := strings.Index(body, `class="fold decided`)
	if i < 0 || !strings.Contains(body[i:], "machine de démonstration &lt;b&gt;isolée&lt;/b&gt;") || !strings.Contains(body[i:], "Risque accepté") {
		t.Errorf("section des décidés absente ou incomplète")
	}
	if w := post(t, h, "/correctifs/decision", url.Values{"action": {"image|inconnu"}, "status": {"in_progress"}}, true); !strings.Contains(w.Body.String(), "plus dans le plan") {
		t.Errorf("geste inconnu : %d %s", w.Code, w.Body.String())
	}
}

// Un seul compte des gestes sur À faire : l'onglet « Tous », ceux des genres et l'en-tête
// comptent les gestes à faire, sans les décidés, annoncés à part.
func TestCorrectifsCountsDecidedApart(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Un second geste, sur une autre machine.
	must(st.ReplacePackages(ctx, "image:api", []store.Pkg{{Ecosystem: "npm", Name: "express", Version: "4"}}, ""))
	must(st.SyncTargets(ctx, "vps2", []store.Target{{ID: "vps2/container:api", Kind: "container", Name: "api", Source: "image:api", CoolifyGit: "github.com/me/api"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-api", Summary: "RCE", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "express", Version: "4"}, []store.PkgVuln{{VulnID: "GHSA-api", Fixed: "4.1"}}))
	srv, _ := New(st, "", "test")
	h := srv.Handler()
	plan, err := st.Actions(ctx, "", "")
	if err != nil || len(plan.Actions) < 2 {
		t.Fatalf("plan : %v %+v", err, plan)
	}
	if w := post(t, h, "/correctifs/decision", url.Values{"action": {plan.Actions[0].ID}, "status": {"in_progress"}}, true); w.Code != http.StatusNoContent {
		t.Fatalf("décision : %d %s", w.Code, w.Body.String())
	}
	if plan, err = st.Actions(ctx, "", ""); err != nil || plan.Decided != 1 {
		t.Fatalf("plan après décision : %v %+v", err, plan)
	}
	todo := strconv.Itoa(plan.Todo())
	_, body, _ := get(t, h, "GET", "/correctifs", nil)
	if !strings.Contains(body, `Tout <span class="n">`+todo+`</span>`) || !strings.Contains(body, `Décidés <span class="n">1</span>`) {
		t.Errorf("onglets : Tout %s et Décidés 1 attendus", todo)
	}
	head := body[strings.Index(body, "<h1>"):strings.Index(body, "</h1>")]
	if !strings.Contains(head, "sur "+todo) && !strings.Contains(head, todo+" geste") {
		t.Errorf("en-tête : %s gestes attendus : %s", todo, head)
	}
	if !strings.Contains(body, "1 geste décidé est à part") || !strings.Contains(body, `Décidés <span class="cap">1 geste `) {
		t.Error("les décidés ne sont pas annoncés à part")
	}
	kinds := 0
	for _, m := range regexp.MustCompile(`name="v" value="[a-z_]+"> [^<]*\((\d+)\)</label>`).FindAllStringSubmatch(body, -1) {
		n, _ := strconv.Atoi(m[1])
		kinds += n
	}
	if strconv.Itoa(kinds) != todo {
		t.Errorf("genres du menu « + Filtre » : %d gestes, attendu %s", kinds, todo)
	}
}

// Issues 40 et 41 : le formulaire propose la décision qu'Argonis connaît et la case qui la pose
// sur tous les constats de la faille sur ce paquet dans le projet.
func TestTriageGroupFromDashboard(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pkgs := []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5.4.21", DevOnly: true, Dep: "indirect", Path: "vitest > vite"}}
	must(st.ReplacePackages(ctx, "image:api", pkgs, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:api", Kind: store.KindContainer, Name: "api", Source: "image:api", Project: "paiement", CoolifyGit: "forge.exemple.fr/paiement/api"},
		{ID: "vps1/container:worker", Kind: store.KindContainer, Name: "worker", Source: "image:api", Project: "paiement", CoolifyGit: "forge.exemple.fr/paiement/api"},
	}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-vite", Severity: "HIGH", Score: 7.5, Summary: "Vite dev server: server.fs.deny bypass"}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5.4.21"}, []store.PkgVuln{{VulnID: "GHSA-vite", Fixed: "6.0.9"}}))
	srv, _ := New(st, "", "test")
	h := srv.Handler()

	_, body, _ := get(t, h, "GET", "/triage/form?target=vps1%2Fcontainer%3Aapi&vuln=GHSA-vite", nil)
	for _, want := range []string{`value="accepted" selected`, "Argonis : Dépendance de développement, via vitest &gt; vite.", `name="group"`, "pour les 2 constats", "dans paiement (2 cibles)"} {
		if !strings.Contains(body, want) {
			t.Errorf("formulaire sans %q :\n%s", want, body)
		}
	}
	must(st.SetTriage(ctx, "vps1/container:worker", "GHSA-vite", store.StatusInProgress, "", time.Time{}))
	if _, body, _ := get(t, h, "GET", "/triage/form?target=vps1%2Fcontainer%3Aapi&vuln=GHSA-vite", nil); !strings.Contains(body, "dont 1 déjà décidé ailleurs, remplacé") {
		t.Errorf("formulaire sans les décisions remplacées :\n%s", body)
	}
	form := url.Values{"target": {"vps1/container:api"}, "vuln": {"GHSA-vite"}, "status": {"accepted"}, "note": {"vitest seulement"}, "group": {"1"}}
	w := post(t, h, "/triage", form, true)
	if w.Code != 200 || w.Header().Get("HX-Refresh") != "true" {
		t.Errorf("décision groupée : %d %s", w.Code, w.Body.String())
	}
	fs, _ := st.Findings(ctx, store.FindingFilter{VulnID: "GHSA-vite", All: true})
	for _, f := range fs {
		if f.Status != store.StatusAccepted || f.Note != "vitest seulement" {
			t.Errorf("%s : %s %q", f.TargetName, f.Status, f.Note)
		}
	}
}
