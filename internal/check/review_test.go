package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/store"
)

// flakyOSV : OSV qui répond à la recherche mais pas pour une fiche.
type flakyOSV struct {
	fakeOSV

	down string
}

func (f flakyOSV) GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	if id == f.down {
		return nil, nil, errors.New("503 Service Unavailable")
	}
	return f.fakeOSV.GetVuln(ctx, id)
}

type downIntel struct{}

func (downIntel) KEVCatalog(context.Context) ([]intel.KEV, error) {
	return nil, errors.New("catalogue injoignable")
}

func (downIntel) Scores(context.Context, []string) ([]intel.EPSS, error) { return nil, nil }

// Une analyse incomplète ne rend jamais de verdict : une fiche manquante cacherait la faille.
func TestIncompleteAnalysisFails(t *testing.T) {
	src := project()
	osvc, ok := src.OSV.(fakeOSV)
	if !ok {
		t.Fatal("faux OSV attendu")
	}
	src.OSV = flakyOSV{fakeOSV: osvc, down: "GHSA-lodash"}
	if _, err := Run(t.Context(), Options{Kind: KindDir, Path: "app", Min: store.PriorityMedium}, src); err == nil || !strings.Contains(err.Error(), "incomplète") {
		t.Fatalf("fiche OSV manquante : %v, attendu une analyse incomplète", err)
	}
	src = project()
	src.Intel, src.KEV = downIntel{}, true
	if _, err := Run(t.Context(), Options{Kind: KindDir, Path: "app", KEVOnly: true}, src); err == nil || !strings.Contains(err.Error(), "KEV") {
		t.Fatalf("KEV injoignable : %v, attendu une analyse incomplète", err)
	}
}

func TestEmptyAnalysis(t *testing.T) {
	src := project()
	src.Scan = func(context.Context, Options) ([]inventory.Package, error) { return nil, nil }
	if _, err := Run(t.Context(), Options{Kind: KindDir, Path: "vide"}, src); !errors.Is(err, ErrEmpty) {
		t.Fatalf("aucun paquet : %v, attendu ErrEmpty", err)
	}
	res, err := Run(t.Context(), Options{Kind: KindDir, Path: "vide", AllowEmpty: true}, src)
	if err != nil || res.Failed() {
		t.Fatalf("--allow-empty : %v", err)
	}
}

// unfixed : une faille critique sans correctif (qs) et une faille partagée par deux paquets,
// corrigée pour l'un (b) mais pas pour l'autre (a).
func unfixed() Sources {
	pkgs := []inventory.Package{
		{Ecosystem: "npm", Name: "qs", Version: "1.0.0", Location: "package-lock.json", Dep: "direct"},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", Location: "package-lock.json", Dep: "direct"},
		{Ecosystem: "npm", Name: "b", Version: "1.0.0", Location: "package-lock.json", Dep: "direct"},
	}
	return Sources{
		OSV: fakeOSV{
			raw: map[string]string{
				"GHSA-qs": `{"id":"GHSA-qs","modified":"2026-11-01T00:00:00Z","aliases":["CVE-2026-4444"],"summary":"qs","severity":[{"type":"CVSS_V3","score":"` + critical + `"}],` +
					`"affected":[{"package":{"ecosystem":"npm","name":"qs"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`,
				"GHSA-shared": `{"id":"GHSA-shared","modified":"2026-11-01T00:00:00Z","summary":"shared","severity":[{"type":"CVSS_V3","score":"` + critical + `"}],` +
					`"affected":[{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]},` +
					`{"package":{"ecosystem":"npm","name":"b"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}`,
			},
			byPkg: map[string][]string{"npm/qs/1.0.0": {"GHSA-qs"}, "npm/a/1.0.0": {"GHSA-shared"}, "npm/b/1.0.0": {"GHSA-shared"}},
		},
		Scan: func(context.Context, Options) ([]inventory.Package, error) { return pkgs, nil },
	}
}

func TestOnlyActionableFails(t *testing.T) {
	src := unfixed()
	res := run(t, Options{Min: store.PriorityMedium}, src)
	// Par défaut, seule la faille partagée sur b (corrigeable) fait échouer.
	if len(res.Blocking) != 1 || res.Blocking[0].Package != "b" {
		t.Fatalf("par défaut : %v", pkgsOf(res.Blocking))
	}
	if got := pkgsOf(res.Waiting()); got != "qs,a" && got != "a,qs" {
		t.Fatalf("en attente : %q, attendu qs et a (la faille de a reste sans geste malgré celui de b)", got)
	}
	if got := pkgsOf(run(t, Options{Min: store.PriorityMedium, Strict: true}, src).Blocking); len(strings.Split(got, ",")) != 3 {
		t.Fatalf("--strict : %q, attendu les trois", got)
	}
	// Exploitée en vrai : bloquante même sans correctif, et nommée puisqu'aucun geste ne la montre.
	src.Intel, src.KEV = fakeIntel{kev: []string{"CVE-2026-4444"}}, true
	res = run(t, Options{Min: store.PriorityMedium}, src)
	if !strings.Contains(pkgsOf(res.Blocking), "qs") {
		t.Fatalf("exploitée sans correctif : %v", pkgsOf(res.Blocking))
	}
	text, js := outputs(t, res)
	if !strings.Contains(text, "! GHSA-qs (qs 1.0.0") || !strings.Contains(text, "En attente d'un correctif : 2 failles") {
		t.Fatalf("texte :\n%s", text)
	}
	var got struct {
		Waiting int `json:"waiting"`
	}
	if err := json.Unmarshal([]byte(js), &got); err != nil || got.Waiting != 2 {
		t.Fatalf("waiting JSON = %d, attendu 2 comme le texte (%v)", got.Waiting, err)
	}
}

func pkgsOf(fs []*store.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Package)
	}
	return strings.Join(out, ",")
}

func outputs(t *testing.T, res *Result) (text, js string) {
	t.Helper()
	var a, b bytes.Buffer
	if err := Write(&a, res, FormatText, false); err != nil {
		t.Fatal(err)
	}
	if err := Write(&b, res, FormatJSON, false); err != nil {
		t.Fatal(err)
	}
	return a.String(), b.String()
}

func TestIgnores(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	file := "# exceptions\n\nCVE-2026-1111  2026-12-31  merge() jamais appelé sur une entrée utilisateur\nGHSA-express  2026-12-01  expirée\n"
	ig, err := ParseIgnores(strings.NewReader(file), IgnoreFile)
	if err != nil || len(ig) != 2 || ig[0].Source != ".argonis-ignore:3" || ig[0].Reason != "merge() jamais appelé sur une entrée utilisateur" {
		t.Fatalf("lecture : %+v %v", ig, err)
	}
	if _, err := ParseIgnores(strings.NewReader("CVE-2026-1 2027-01-01\n"), IgnoreFile); err == nil {
		t.Fatal("exception sans raison acceptée")
	}
	if _, err := ParseIgnores(strings.NewReader("CVE-2026-1 2027-13-45 raison\n"), IgnoreFile); err == nil {
		t.Fatal("date impossible acceptée")
	}

	res := run(t, Options{Ignores: ig, Now: now}, project())
	if len(res.Blocking) != 1 || res.Blocking[0].VulnID != "GHSA-express" {
		t.Fatalf("bloquantes : %s (l'exception expirée ne doit plus compter)", ids(res.Blocking))
	}
	if len(res.Ignored) != 1 || res.Ignored[0].Finding.VulnID != "GHSA-lodash" || len(res.Expired) != 1 {
		t.Fatalf("écartées %d, expirées %d", len(res.Ignored), len(res.Expired))
	}
	text, js := outputs(t, res)
	if !strings.Contains(text, "Écartées par une exception : 1.") || !strings.Contains(text, "merge() jamais appelé") || !strings.Contains(text, "Exception expirée le 2026-12-01") {
		t.Fatalf("texte :\n%s", text)
	}
	if !strings.Contains(js, `"ignored": [`) || !strings.Contains(js, `"source": ".argonis-ignore:3"`) {
		t.Fatalf("JSON :\n%s", js)
	}
	var sarif bytes.Buffer
	if err := Write(&sarif, res, FormatSARIF, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sarif.String(), `"justification": "merge() jamais appelé sur une entrée utilisateur (.argonis-ignore:3)"`) {
		t.Fatalf("SARIF sans suppression :\n%s", sarif.String())
	}
	// --ignore, insensible à la casse.
	res = run(t, Options{Ignores: CLIIgnores("ghsa-lodash, GHSA-express")}, project())
	if res.Failed() || len(res.Ignored) != 2 {
		t.Fatalf("--ignore : bloquantes %s, écartées %d", ids(res.Blocking), len(res.Ignored))
	}
}
