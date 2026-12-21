package check

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/store"
)

// TestBaseline : une référence écrite sur un projet endetté le fait passer ; une faille qui n'y
// est pas (autre faille, autre paquet, autre projet) fait échouer ; la version ne compte pas.
func TestBaseline(t *testing.T) {
	res := run(t, Options{}, project())
	if ids(res.Blocking) != "GHSA-lodash,GHSA-express" {
		t.Fatalf("sans référence : %s", ids(res.Blocking))
	}
	bl := NewBaseline([]*Result{res}, time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC))
	if len(bl.Findings) != 2 || bl.Findings[0].Project != "app" || bl.Findings[0].Package != "express" || bl.Written != "2026-12-21" {
		t.Fatalf("référence : %+v", bl)
	}
	path := filepath.Join(t.TempDir(), ".argonis-baseline.json")
	var buf bytes.Buffer
	if err := bl.Write(&buf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	read, err := ReadBaseline(path)
	if err != nil || len(read.Findings) != 2 || read.Source != path {
		t.Fatalf("relecture : %+v %v", read, err)
	}

	// Tout est connu : la commande passe, la sortie dit ce qui reste à résorber.
	res = run(t, Options{Baseline: read}, project())
	if res.Failed() || len(res.Known) != 2 {
		t.Fatalf("connues : bloquantes %s, connues %d", ids(res.Blocking), len(res.Known))
	}
	text, js := outputs(t, res)
	if !strings.Contains(text, "OK : aucune nouvelle faille pertinente") || !strings.Contains(text, "Déjà dans la référence ("+path+") : 2 constats dépassent") {
		t.Fatalf("texte :\n%s", text)
	}
	if !strings.Contains(js, `"known": [`) || !strings.Contains(js, `"baseline_resolved": 0`) {
		t.Fatalf("JSON :\n%s", js)
	}

	// Seul lodash est connu, et sous une autre version et par sa CVE : express est nouvelle.
	only := &Baseline{Version: BaselineVersion, Source: "ref", Findings: []BaselineEntry{
		{Project: "app", ID: "CVE-2026-1111", Ecosystem: "npm", Package: "lodash", Version: "4.17.19"},
		{Project: "app", ID: "GHSA-parti", Ecosystem: "npm", Package: "left-pad", Version: "1.0.0"},
	}}
	res = run(t, Options{Baseline: only}, project())
	if ids(res.Blocking) != "GHSA-express" || ids(res.Known) != "GHSA-lodash" {
		t.Fatalf("une nouvelle : bloquantes %s, connues %s", ids(res.Blocking), ids(res.Known))
	}
	text, _ = outputs(t, res)
	if !strings.Contains(text, "ÉCHEC : 1 nouveau constat dépasse le seuil") || !strings.Contains(text, "Résorbées : 1 faille de la référence ne se trouve plus") {
		t.Fatalf("texte :\n%s", text)
	}
	var sarif bytes.Buffer
	if err := Write(&sarif, res, FormatSARIF, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sarif.String(), `"baselineState": "new"`) || !strings.Contains(sarif.String(), `"baselineState": "unchanged"`) {
		t.Fatalf("SARIF sans état de référence :\n%s", sarif.String())
	}

	// La même faille dans un autre projet est nouvelle.
	res = run(t, Options{Baseline: read, Name: "autre"}, project())
	if len(res.Known) != 0 || !res.Failed() {
		t.Fatalf("autre projet : connues %s", ids(res.Known))
	}

	if _, err := ReadBaseline(filepath.Join(t.TempDir(), "absente.json")); err == nil || !strings.Contains(err.Error(), "--write-baseline") {
		t.Errorf("référence absente : %v", err)
	}
	bad := filepath.Join(t.TempDir(), "v9.json")
	if err := os.WriteFile(bad, []byte(`{"version":9,"findings":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBaseline(bad); err == nil {
		t.Error("version inconnue acceptée")
	}
}

// TestCodeQuality : un problème par faille pertinente (le bruit avec all), gravité selon le
// verdict et la priorité, empreinte stable et unique, chemin depuis la racine du dépôt.
func TestCodeQuality(t *testing.T) {
	res := run(t, Options{Min: store.PriorityMedium}, project())
	issues := codeQuality(t, []*Result{res}, false)
	if len(issues) != 2 {
		t.Fatalf("%d problèmes, attendu 2", len(issues))
	}
	by := map[string]cqIssue{}
	for _, i := range issues {
		by[i.CheckName] = i
	}
	lodash, express := by["GHSA-lodash"], by["GHSA-express"]
	if lodash.Severity != cqCritical || !strings.Contains(lodash.Description, "Au-dessus du seuil") || lodash.Location.Path != "app/package-lock.json" || lodash.Location.Lines.Begin != 1 {
		t.Errorf("lodash : %+v", lodash)
	}
	if express.Severity != cqInfo || strings.Contains(express.Description, "seuil") {
		t.Errorf("express (basse, sous le seuil) : %+v", express)
	}
	hex := regexp.MustCompile(`^[0-9a-f]{32}$`)
	if !hex.MatchString(lodash.Fingerprint) || lodash.Fingerprint == express.Fingerprint || lodash.Type != "issue" || !slices.Equal(lodash.Categories, []string{"Security"}) {
		t.Errorf("empreintes : %q %q", lodash.Fingerprint, express.Fingerprint)
	}
	again := codeQuality(t, []*Result{run(t, Options{Min: store.PriorityMedium}, project())}, false)
	if again[0].Fingerprint != issues[0].Fingerprint {
		t.Error("empreinte instable d'une analyse à l'autre")
	}
	// Sans la version : une montée qui ne corrige pas garde l'empreinte ; deux versions au même
	// emplacement restent distinctes.
	twin := []cqIssue{{Fingerprint: "a"}, {Fingerprint: "a"}, {Fingerprint: "b"}}
	uniqueFingerprints(twin)
	if twin[0].Fingerprint != "a" || twin[1].Fingerprint == "a" || twin[2].Fingerprint != "b" {
		t.Errorf("empreintes en double : %+v", twin)
	}
	bumped := project()
	scan := bumped.Scan
	bumped.Scan = func(ctx context.Context, o Options) ([]inventory.Package, error) {
		pkgs, err := scan(ctx, o)
		out := slices.Clone(pkgs)
		out[0].Version = "4.17.19" // lodash, toujours vulnérable
		return out, err
	}
	bumped.OSV = withVersion(bumped.OSV.(fakeOSV), "npm/lodash/4.17.19", "GHSA-lodash")
	moved := codeQuality(t, []*Result{run(t, Options{Min: store.PriorityMedium}, bumped)}, false)
	if i := slices.IndexFunc(moved, func(i cqIssue) bool { return i.CheckName == "GHSA-lodash" }); i < 0 || moved[i].Fingerprint != lodash.Fingerprint {
		t.Error("une montée de version qui ne corrige pas doit garder l'empreinte")
	}
	// Le bruit avec all ; plusieurs projets en une liste.
	if n := len(codeQuality(t, []*Result{res}, true)); n != 3 {
		t.Errorf("--all : %d problèmes", n)
	}
	other := run(t, Options{Kind: KindDir, Path: "web", Min: store.PriorityMedium}, project())
	both := codeQuality(t, []*Result{res, other}, false)
	if len(both) != 4 || both[2].Location.Path != "web/package-lock.json" {
		t.Errorf("deux projets : %+v", both)
	}
}

func codeQuality(t *testing.T, rs []*Result, all bool) []cqIssue {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteAll(&buf, rs, FormatCodeQuality, all); err != nil {
		t.Fatal(err)
	}
	var out []cqIssue
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("%v\n%s", err, buf.String())
	}
	return out
}

// withVersion : la même source OSV, qui connaît aussi cette version du paquet.
func withVersion(f fakeOSV, key string, ids ...string) fakeOSV {
	by := map[string][]string{}
	for k, v := range f.byPkg {
		by[k] = v
	}
	by[key] = ids
	f.byPkg = by
	return f
}
