package web

import (
	"encoding/csv"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/export"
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
	if !strings.HasPrefix(body, export.BOM) {
		t.Fatal("CSV sans BOM")
	}
	recs, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(body, export.BOM))).ReadAll()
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
		`href="/failles/export?format=csv&amp;kev=1&amp;priority=haute&amp;q=lodash&amp;relevance=all"`,
		`href="/failles/export?format=csv&amp;kev=1&amp;priority=haute&amp;q=lodash&amp;relevance=all&amp;sep=%3B"`,
		`href="/failles/export?format=json&amp;kev=1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("lien d'export sans les filtres de la page : %s", want)
		}
	}
	// Et le lien suivi exporte bien la liste filtrée.
	if _, body, _ = get(t, h, "GET", exportURL(filterFrom(url.Values{"q": {"introuvable"}}), "json", ""), nil); strings.TrimSpace(body) != "[]" {
		t.Fatalf("filtre perdu : %s", body)
	}
}
