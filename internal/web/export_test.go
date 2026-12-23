package web

import (
	"encoding/csv"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/store"
)

func TestExportFindings(t *testing.T) {
	srv, err := New(seed(t), "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	code, body, hdr := get(t, h, "GET", "/failles/export?format=csv", nil)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/csv") || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") {
		t.Fatalf("CSV : %d %v", code, hdr)
	}
	if strings.HasPrefix(body, export.BOM) {
		t.Fatal("BOM dans le CSV à virgules")
	}
	recs, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(recs) != 2 || recs[0][0] != "priorite" || !strings.Contains(strings.Join(recs[1], ","), "GHSA-aaaa-bbbb-cccc") {
		t.Fatalf("CSV illisible (%v) :\n%s", err, body)
	}

	code, body, _ = get(t, h, "GET", "/failles/export?format=json&all=1", nil)
	var rows []map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &rows) != nil || len(rows) != 1 || rows[0]["vuln_id"] != "GHSA-aaaa-bbbb-cccc" {
		t.Fatalf("JSON : %d\n%s", code, body)
	}

	// Les filtres de la page s'appliquent.
	if code, body, _ = get(t, h, "GET", "/failles/export?format=json&q=introuvable", nil); code != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("filtre ignoré : %d %s", code, body)
	}
	if code, _, _ = get(t, h, "GET", "/failles/export?format=xlsx", nil); code != 400 {
		t.Fatalf("format inconnu : %d", code)
	}
	if code, body, _ = get(t, h, "GET", "/failles/export?format=csv&sep=%3B", nil); code != 200 || !strings.HasPrefix(body, export.BOM+"priorite;niveau;") {
		t.Fatalf("sep=; : %d %.60q", code, body)
	}
	if code, _, _ = get(t, h, "GET", "/failles/export?sep=%7C", nil); code != 400 {
		t.Fatalf("séparateur inconnu : %d", code)
	}
	// La page Failles propose le téléchargement de la liste affichée, filtres compris.
	_, body, _ = get(t, h, "GET", "/failles?q=lodash&kev=1&priority=haute&relevance=all", nil)
	for _, want := range []string{
		`href="/failles/export?f=exploitee%3Aest%3Aoui&amp;f=priorite%3Aest%3Aurgent&amp;f=priorite%3Aest%3Ahaute&amp;format=csv&amp;q=lodash&amp;relevance=all"`,
		`href="/failles/export?f=exploitee%3Aest%3Aoui&amp;f=priorite%3Aest%3Aurgent&amp;f=priorite%3Aest%3Ahaute&amp;format=csv&amp;q=lodash&amp;relevance=all&amp;sep=%3B"`,
		`href="/failles/export?f=exploitee%3Aest%3Aoui&amp;f=priorite%3Aest%3Aurgent&amp;f=priorite%3Aest%3Ahaute&amp;format=json&amp;q=lodash`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("lien d'export sans les filtres de la page : %s", want)
		}
	}
	// Et le lien suivi exporte bien la liste filtrée.
	if _, body, _ = get(t, h, "GET", exportURL("", "", filterFrom(url.Values{"q": {"introuvable"}}), "json", "", nil, false), nil); strings.TrimSpace(body) != "[]" {
		t.Fatalf("filtre perdu : %s", body)
	}
}

// Les liens d'export de Failles reprennent le dossier et l'étiquette affichés (QA du tour 8 :
// le CSV d'une page filtrée sortait tout le parc), et l'export dit qui a décidé et quand.
func TestExportFollowsScopeAndDecisions(t *testing.T) {
	st := seed(t)
	ctx := t.Context()
	if err := st.SetFleetRules(ctx, "client-a=project:perso*", "env:prod=node:vps1"); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, body, _ := get(t, h, "GET", "/failles?dossier=client-a&etiquette=env:prod", nil)
	for _, want := range []string{
		`href="/failles/export?dossier=client-a&amp;etiquette=env%3Aprod&amp;format=csv"`,
		`href="/failles/export?dossier=client-a&amp;etiquette=env%3Aprod&amp;format=json"`,
		`href="/failles/export?all=1&amp;dossier=client-a&amp;etiquette=env%3Aprod&amp;format=csv"`,
		`href="/projets/etat.md?dossier=client-a&amp;etiquette=env%3Aprod" download`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("lien d'export sans le dossier affiché : %s", want)
		}
	}
	if _, body, _ = get(t, h, "GET", "/projets/etat?dossier=client-a", nil); !strings.Contains(body, `href="/projets/etat.md?dossier=client-a" download`) {
		t.Errorf("fichier .md de Projets sans le dossier : %s", body)
	}
	// Un autre dossier : le lien l'exporte, lui, sans le cookie du premier.
	if _, body, _ = get(t, h, "GET", "/failles/export?format=json&dossier=ailleurs", nil); strings.TrimSpace(body) != "[]" {
		t.Errorf("dossier sans cible : %s", body)
	}

	form := url.Values{"target": {"vps1/container:app123"}, "vuln": {"GHSA-aaaa-bbbb-cccc"}, "status": {store.StatusAccepted}, "note": {"réseau isolé"}}
	if w := post(t, h, "/triage", form, true); w.Code != 200 {
		t.Fatalf("décision : %d", w.Code)
	}
	_, body, _ = get(t, h, "GET", "/failles/export?format=json&all=1&dossier=client-a", nil)
	var rows []map[string]any
	if err := json.Unmarshal([]byte(body), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("JSON : %v\n%s", err, body)
	}
	r := rows[0]
	if r["folder"] != "client-a" || r["decision_note"] != "réseau isolé" || r["decision_by"] != "accès local sans connexion" || r["decision_at"] == "" || r["status"] != store.StatusAccepted {
		t.Errorf("décision exportée : %v", r)
	}
	if labels, _ := r["labels"].([]any); len(labels) != 1 || labels[0] != "env:prod" {
		t.Errorf("étiquettes : %v", r["labels"])
	}
}
