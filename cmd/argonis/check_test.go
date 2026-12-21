package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/check"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

func TestParseCheck(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "app.tar")
	if err := os.WriteFile(img, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := parseCheck([]string{"--format", "sarif", dir, "--kev"}, io.Discard)
	if err != nil || c.opts.Path != dir || c.opts.Kind != check.KindDir || c.format != "sarif" || !c.opts.KEVOnly || c.opts.Min != "" {
		t.Fatalf("dossier entre les options : %+v %v", c, err)
	}
	c, err = parseCheck([]string{"--image", img, "--min", "urgent"}, io.Discard)
	if err != nil || c.opts.Kind != check.KindImage || c.opts.Min != store.PriorityUrgent {
		t.Fatalf("image : %+v %v", c, err)
	}
	if c, err = parseCheck([]string{dir}, io.Discard); err != nil || c.opts.Min != store.PriorityMedium || c.format != check.FormatText || c.opts.Strict || c.opts.AllowEmpty {
		t.Fatalf("valeurs par défaut : %+v %v", c, err)
	}
	// Exceptions : le fichier du dossier analysé, puis --ignore (répétable).
	if err := os.WriteFile(filepath.Join(dir, check.IgnoreFile), []byte("CVE-2026-1  2027-01-31  jamais appelé\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = parseCheck([]string{dir, "--ignore", "GHSA-a,GHSA-b", "--ignore", "GHSA-c", "--strict", "--allow-empty"}, io.Discard)
	if err != nil || len(c.opts.Ignores) != 4 || c.opts.Ignores[0].ID != "CVE-2026-1" || c.opts.Ignores[0].Expires.IsZero() || c.opts.Ignores[3].ID != "GHSA-c" || !c.opts.Strict || !c.opts.AllowEmpty {
		t.Fatalf("exceptions : %+v %v", c.opts, err)
	}
	if _, err := parseCheck([]string{dir, "--ignore-file", filepath.Join(dir, "absent")}, io.Discard); err == nil {
		t.Error("fichier d'exceptions absent accepté")
	}
	bad := filepath.Join(dir, "sans-raison")
	if err := os.WriteFile(bad, []byte("CVE-2026-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := parseCheck([]string{dir, "--ignore-file", bad}, io.Discard); err == nil || !strings.Contains(err.Error(), "sans raison") {
		t.Errorf("exception sans raison : %v", err)
	}
	if c, err = parseCheck([]string{dir, "--format", "codequality"}, io.Discard); err != nil || c.format != check.FormatCodeQuality {
		t.Fatalf("codequality : %+v %v", c, err)
	}
	ref := filepath.Join(dir, "ref.json")
	if err := os.WriteFile(ref, []byte(`{"version":1,"findings":[{"project":".","id":"GHSA-a","ecosystem":"npm","package":"a"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err = parseCheck([]string{dir, "--baseline", ref}, io.Discard); err != nil || c.opts.Baseline == nil || len(c.opts.Baseline.Findings) != 1 {
		t.Fatalf("--baseline : %+v %v", c.opts, err)
	}
	for _, bad := range [][]string{
		{dir, "--baseline", filepath.Join(dir, "absente.json")},
		{dir, "--baseline", ref, "--write-baseline", ref},
		{"--min", "basse", dir},
		{"--format", "xml", dir},
		{dir, dir, "--name", "x"},
		{dir, img},
		{"--image", img, dir},
		{"--image", dir},
		{img},
		{filepath.Join(dir, "absent")},
	} {
		if _, err := parseCheck(bad, io.Discard); err == nil {
			t.Errorf("%v accepté", bad)
		}
	}
}

type oneVulnOSV struct{}

func (oneVulnOSV) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(pkgs))
	for i, p := range pkgs {
		if p.Name == "lodash" {
			out[i] = []osv.Ref{{ID: "GHSA-lodash", Modified: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}}
		}
	}
	return out, nil
}

func (oneVulnOSV) GetVuln(context.Context, string) (*osvschema.Vulnerability, []byte, error) {
	raw := []byte(`{"id":"GHSA-lodash","modified":"2026-11-01T00:00:00Z","summary":"Prototype pollution",` +
		`"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],` +
		`"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`)
	v, err := osv.ParseVuln(raw)
	return v, raw, err
}

// TestCheckExitCode : code 3 au-dessus du seuil, 0 en dessous ; le rapport part dans le
// fichier demandé et le résumé reste sur la sortie standard.
func TestCheckExitCode(t *testing.T) {
	src := check.Sources{OSV: oneVulnOSV{}, Scan: func(context.Context, check.Options) ([]inventory.Package, error) {
		return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "package-lock.json", Dep: "direct"}}, nil
	}}
	out := filepath.Join(t.TempDir(), "argonis.sarif")
	c := checkFlags{opts: check.Options{Kind: check.KindDir, Path: ".", Min: store.PriorityMedium}, format: check.FormatSARIF, output: out}
	var stdout bytes.Buffer
	err := checkWith(t.Context(), c, src, &stdout)
	if !errors.Is(err, errAboveThreshold) {
		t.Fatalf("au-dessus du seuil : %v, attendu le code %d", err, errAboveThreshold)
	}
	if b, rerr := os.ReadFile(out); rerr != nil || !strings.Contains(string(b), `"ruleId": "GHSA-lodash"`) {
		t.Fatalf("SARIF : %v\n%s", rerr, b)
	}
	if !strings.Contains(stdout.String(), "ÉCHEC") {
		t.Fatalf("résumé :\n%s", stdout.String())
	}

	c.opts.Min, c.output = store.PriorityHigh, ""
	stdout.Reset()
	if err := checkWith(t.Context(), c, src, &stdout); err != nil {
		t.Fatalf("sous le seuil : %v", err)
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Fatalf("SARIF sur la sortie standard :\n%s", stdout.String())
	}

	// Aucun paquet : une erreur (code 1), pas un « OK ».
	empty := check.Sources{OSV: oneVulnOSV{}, Scan: func(context.Context, check.Options) ([]inventory.Package, error) { return nil, nil }}
	if err := checkWith(t.Context(), c, empty, io.Discard); !errors.Is(err, check.ErrEmpty) || errors.Is(err, errAboveThreshold) {
		t.Fatalf("analyse vide : %v", err)
	}
	c.opts.AllowEmpty = true
	if err := checkWith(t.Context(), c, empty, io.Discard); err != nil {
		t.Fatalf("--allow-empty : %v", err)
	}
}

// TestCheckBaseline : --write-baseline écrit la référence et réussit, même au-dessus du seuil ;
// --baseline ne fait ensuite échouer que sur une faille qu'elle ne connaît pas.
func TestCheckBaseline(t *testing.T) {
	pkgs := []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "package-lock.json", Dep: "direct"}}
	src := check.Sources{OSV: oneVulnOSV{}, Scan: func(context.Context, check.Options) ([]inventory.Package, error) { return pkgs, nil }}
	ref := filepath.Join(t.TempDir(), ".argonis-baseline.json")
	c := checkFlags{opts: check.Options{Kind: check.KindDir, Path: ".", Min: store.PriorityMedium}, format: check.FormatText, writeBase: ref}
	var stdout bytes.Buffer
	if err := checkWith(t.Context(), c, src, &stdout); err != nil {
		t.Fatalf("--write-baseline : %v", err)
	}
	if !strings.Contains(stdout.String(), "OK : aucune nouvelle") || !strings.Contains(stdout.String(), "Déjà dans la référence") {
		t.Fatalf("sortie :\n%s", stdout.String())
	}
	b, err := os.ReadFile(ref)
	if err != nil || !strings.Contains(string(b), `"project": "."`) || !strings.Contains(string(b), `"id": "GHSA-lodash"`) {
		t.Fatalf("référence : %v\n%s", err, b)
	}

	c, err = parseCheck([]string{".", "--baseline", ref}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkWith(t.Context(), c, src, io.Discard); err != nil {
		t.Fatalf("faille connue : %v", err)
	}
	pkgs = append(pkgs, inventory.Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "apps/web/package-lock.json", Dep: "direct"})
	c.paths = []string{".", "apps/web"}
	src.Scan = func(_ context.Context, o check.Options) ([]inventory.Package, error) {
		if o.Path == "apps/web" {
			return pkgs[1:], nil
		}
		return pkgs[:1], nil
	}
	stdout.Reset()
	if err := checkWith(t.Context(), c, src, &stdout); !errors.Is(err, errAboveThreshold) || !strings.Contains(stdout.String(), "1 nouveau constat") {
		t.Fatalf("la même faille dans un autre projet est nouvelle : %v\n%s", err, stdout.String())
	}
}

// TestCheckProjects : plusieurs projets d'un même dépôt, chacun son verdict et ses exceptions ;
// la commande échoue si l'un d'eux échoue, et un seul SARIF les porte tous.
func TestCheckProjects(t *testing.T) {
	t.Chdir(t.TempDir()) // chemins relatifs, comme dans une CI : les emplacements disent le projet
	api, web := "api", "web"
	for _, d := range []string{api, web} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(web, check.IgnoreFile), []byte("GHSA-lodash  accepté pour ce projet\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := check.Sources{OSV: oneVulnOSV{}, Scan: func(context.Context, check.Options) ([]inventory.Package, error) {
		return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "package-lock.json", Dep: "direct"}}, nil
	}}
	c, err := parseCheck([]string{api, web, "--format", "sarif"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	if err := checkWith(t.Context(), c, src, &stdout); !errors.Is(err, errAboveThreshold) {
		t.Fatalf("un projet au-dessus du seuil : %v", err)
	}
	sarif := stdout.String()
	if strings.Count(sarif, `"driver"`) != 1 || strings.Count(sarif, `"ruleId": "GHSA-lodash"`) != 2 || !strings.Contains(sarif, "api/package-lock.json") || !strings.Contains(sarif, `"suppressions"`) {
		t.Fatalf("un seul SARIF, une exécution, les deux projets :\n%s", sarif)
	}
	c.format = check.FormatText
	stdout.Reset()
	_ = checkWith(t.Context(), c, src, &stdout)
	if txt := stdout.String(); strings.Count(txt, "Argonis check : ") != 2 || !strings.Contains(txt, "Bilan : 1 projet sur 2 au-dessus du seuil : api.") {
		t.Fatalf("texte :\n%s", txt)
	}
	c.format = check.FormatJSON
	stdout.Reset()
	_ = checkWith(t.Context(), c, src, &stdout)
	if js := strings.TrimSpace(stdout.String()); !strings.HasPrefix(js, "[") || strings.Count(js, `"failed": true`) != 1 {
		t.Fatalf("JSON : une liste de résultats :\n%s", js)
	}
	// Un projet sans paquet n'empêche pas l'autre : code 1 s'il n'y a pas d'échec ailleurs.
	empty := check.Sources{OSV: oneVulnOSV{}, Scan: func(_ context.Context, o check.Options) ([]inventory.Package, error) {
		if o.Path == api {
			return nil, nil
		}
		return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "package-lock.json", Dep: "direct"}}, nil
	}}
	stdout.Reset()
	if err := checkWith(t.Context(), c, empty, &stdout); !errors.Is(err, check.ErrEmpty) || errors.Is(err, errAboveThreshold) || !strings.Contains(stdout.String(), `"target": "web"`) {
		t.Fatalf("projet vide : %v\n%s", err, stdout.String())
	}
}
