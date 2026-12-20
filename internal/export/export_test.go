package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

func TestCell(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"lodash":                 "lodash",
		"=HYPERLINK(\"x\")":      "'=HYPERLINK(\"x\")",
		"+1+1":                   "'+1+1",
		"-2+3":                   "'-2+3",
		"@SUM(A1)":               "'@SUM(A1)",
		"\t=1":                   "'\t=1",
		"\r=1":                   "'\r=1",
		"a=1":                    "a=1",
		"CVE-2026-1111 =1":       "CVE-2026-1111 =1",
		"4.17.21":                "4.17.21",
		"https://osv.dev/x?y=-1": "https://osv.dev/x?y=-1",
	} {
		if got := Cell(in); got != want {
			t.Errorf("Cell(%q) = %q, attendu %q", in, got, want)
		}
	}
}

// hostile : un constat dont chaque texte venu de l'extérieur tente une formule.
func hostile() *store.Finding {
	return &store.Finding{
		FindingTarget:  &store.FindingTarget{TargetID: "n/container:x", TargetName: "=cmd|' /C calc'!A0", Node: "@node", Project: "+proj", Kind: store.KindContainer, Origin: store.OriginOwn},
		FindingVuln:    &store.FindingVuln{VulnID: "GHSA-x", CVEs: []string{"CVE-2026-1"}, Summary: "-1+1 =HYPERLINK(\"http://evil\")", Severity: "HIGH", Score: 7.5},
		FindingPackage: &store.FindingPackage{Ecosystem: "npm", Package: "=evil", Version: "1.0.0", Locations: []string{"package-lock.json"}},
		Fixed:          "1.0.1",
		Priority:       30,
		Relevance:      relevance.Relevant,
		Reasons:        []relevance.Reason{{Code: "x", Text: "=raison", Basis: relevance.Detected}},
	}
}

func TestCSVNoFormula(t *testing.T) {
	var buf bytes.Buffer
	if err := Findings(&buf, FormatCSV, 0, []*store.Finding{hostile()}); err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(buf.Bytes(), []byte(BOM)) {
		t.Fatal("BOM dans un CSV à virgules : un script lirait « \ufeffpriorite »")
	}
	recs, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(recs) != 2 || len(recs[0]) != len(recs[1]) {
		t.Fatalf("CSV illisible : %v %v", err, recs)
	}
	for i, cell := range recs[1] {
		if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
			t.Errorf("colonne %s : %q commence par un caractère de formule", recs[0][i], cell)
		}
	}
	row := map[string]string{}
	for i, h := range recs[0] {
		row[h] = recs[1][i]
	}
	if row["paquet"] != "'=evil" || row["cible"] != "'=cmd|' /C calc'!A0" || row["priorite"] != "30" || row["corrigee_en"] != "1.0.1" {
		t.Fatalf("ligne : %v", row)
	}
}

func TestJSON(t *testing.T) {
	for n, want := range map[int]int{0: 0, 1: 1, 3: 3} {
		found := make([]*store.Finding, n)
		for i := range found {
			found[i] = hostile()
		}
		var buf bytes.Buffer
		if err := Findings(&buf, FormatJSON, ';', found); err != nil {
			t.Fatal(err)
		}
		var rows []Row
		if err := json.Unmarshal(buf.Bytes(), &rows); err != nil || len(rows) != want {
			t.Fatalf("%d constats : %v\n%s", n, err, buf.String())
		}
		// Le JSON garde les valeurs telles quelles : l'échappement ne vaut que pour un tableur.
		if n > 0 && (rows[0].Package != "=evil" || rows[0].Level != store.PriorityMedium || rows[0].Stage != store.StageAvailable) {
			t.Fatalf("ligne : %+v", rows[0])
		}
	}
	if _, err := NewWriter(&bytes.Buffer{}, "xlsx", 0); err == nil {
		t.Fatal("format inconnu accepté")
	}
}

func TestSeparator(t *testing.T) {
	for in, want := range map[string]rune{"": ',', ",": ',', ";": ';', "tab": '\t'} {
		if got, err := ParseSep(in); err != nil || got != want {
			t.Errorf("ParseSep(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseSep("|"); err == nil {
		t.Error("séparateur inconnu accepté")
	}
	var buf bytes.Buffer
	if err := Findings(&buf, FormatCSV, ';', []*store.Finding{hostile()}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), BOM) {
		t.Fatal("CSV pour Excel sans BOM UTF-8 : Excel le lirait en Windows-1252")
	}
	r := csv.NewReader(strings.NewReader(strings.TrimPrefix(buf.String(), BOM)))
	r.Comma = ';'
	recs, err := r.ReadAll()
	if err != nil || len(recs) != 2 || recs[0][0] != "priorite" || recs[0][1] != "niveau" || len(recs[1]) != len(header) {
		t.Fatalf("CSV « ; » : %v %v", err, recs)
	}
}
