package web

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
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
	// La page Failles propose le téléchargement.
	if _, body, _ = get(t, h, "GET", "/failles", nil); !strings.Contains(body, `href="/failles/export?format=csv"`) {
		t.Fatal("lien d'export absent de la page Failles")
	}
}
