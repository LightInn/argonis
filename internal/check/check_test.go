package check

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// fakeOSV répond comme OSV.dev pour quelques paquets.
type fakeOSV struct {
	raw   map[string]string   // fiche par identifiant
	byPkg map[string][]string // « écosystème/nom/version » → fiches
}

func (f fakeOSV) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(pkgs))
	for i, p := range pkgs {
		for _, id := range f.byPkg[p.Ecosystem+"/"+p.Name+"/"+p.Version] {
			out[i] = append(out[i], osv.Ref{ID: id, Modified: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)})
		}
	}
	return out, nil
}

func (f fakeOSV) GetVuln(_ context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	raw := []byte(f.raw[id])
	v, err := osv.ParseVuln(raw)
	return v, raw, err
}

type fakeIntel struct{ kev []string }

func (f fakeIntel) KEVCatalog(context.Context) ([]intel.KEV, error) {
	var out []intel.KEV
	for _, c := range f.kev {
		out = append(out, intel.KEV{CVE: c, Name: c, Added: "2026-11-02"})
	}
	return out, nil
}

func (fakeIntel) Scores(context.Context, []string) ([]intel.EPSS, error) { return nil, nil }

const (
	critical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" // 9,8 : priorité 39 (moyenne)
	medium   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" // 5,3 : priorité 21 (basse)
)

func advisory(id, cve, pkg, fixed, vector, summary string) string {
	return `{"id":"` + id + `","modified":"2026-11-01T00:00:00Z","published":"2026-10-01T00:00:00Z","aliases":["` + cve + `"],` +
		`"summary":"` + summary + `","severity":[{"type":"CVSS_V3","score":"` + vector + `"}],` +
		`"affected":[{"package":{"ecosystem":"npm","name":"` + pkg + `"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`
}

// project : lodash (critique, dépendance directe), minimist (critique, mais de développement
// seulement : du bruit) et express (moyenne).
func project() Sources {
	pkgs := []inventory.Package{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "package-lock.json", Dep: "direct"},
		{Ecosystem: "npm", Name: "minimist", Version: "1.2.0", Location: "package-lock.json", Dep: "direct", DevOnly: true},
		{Ecosystem: "npm", Name: "express", Version: "4.19.0", Location: "package-lock.json", Dep: "direct"},
	}
	return Sources{
		OSV: fakeOSV{
			raw: map[string]string{
				"GHSA-lodash":   advisory("GHSA-lodash", "CVE-2026-1111", "lodash", "4.17.21", critical, "Prototype pollution in lodash"),
				"GHSA-minimist": advisory("GHSA-minimist", "CVE-2026-2222", "minimist", "1.2.6", critical, "Prototype pollution in minimist"),
				"GHSA-express":  advisory("GHSA-express", "CVE-2026-3333", "express", "4.20.0", medium, "=HYPERLINK(\\\"x\\\") open redirect"),
			},
			byPkg: map[string][]string{
				"npm/lodash/4.17.20":  {"GHSA-lodash"},
				"npm/minimist/1.2.0":  {"GHSA-minimist"},
				"npm/express/4.19.0":  {"GHSA-express"},
				"npm/unrelated/1.0.0": nil,
			},
		},
		Scan: func(context.Context, Options) ([]inventory.Package, error) { return pkgs, nil },
	}
}

func run(t *testing.T, o Options, src Sources) *Result {
	t.Helper()
	if o.Kind == "" {
		o.Kind, o.Path = KindDir, "app"
	}
	res, err := Run(t.Context(), o, src)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func ids(fs []*store.Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.VulnID)
	}
	return strings.Join(out, ",")
}

func TestThresholds(t *testing.T) {
	cases := []struct {
		name string
		o    Options
		kev  []string
		want string // failles qui font échouer
	}{
		{"moyenne : la critique pertinente échoue, le bruit non", Options{Min: store.PriorityMedium}, nil, "GHSA-lodash"},
		{"haute : rien sans exploitation", Options{Min: store.PriorityHigh}, nil, ""},
		{"toute priorité : la moyenne aussi", Options{}, nil, "GHSA-lodash,GHSA-express"},
		{"--kev sans faille exploitée", Options{KEVOnly: true}, nil, ""},
		{"--kev : seule l'exploitée", Options{KEVOnly: true}, []string{"CVE-2026-1111"}, "GHSA-lodash"},
		{"--kev ne repêche pas le bruit", Options{KEVOnly: true}, []string{"CVE-2026-2222"}, ""},
		{"exploitée : haute", Options{Min: store.PriorityHigh}, []string{"CVE-2026-1111"}, "GHSA-lodash"},
		{"exploitée et exposée : urgente", Options{Min: store.PriorityUrgent, Exposed: true}, []string{"CVE-2026-1111"}, "GHSA-lodash"},
		{"exploitée, non exposée : pas urgente", Options{Min: store.PriorityUrgent}, []string{"CVE-2026-1111"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := project()
			if c.kev != nil {
				src.Intel, src.KEV = fakeIntel{kev: c.kev}, true
			}
			res := run(t, c.o, src)
			if got := ids(res.Blocking); got != c.want {
				t.Fatalf("bloquantes = %q, attendu %q", got, c.want)
			}
			if res.Failed() != (c.want != "") {
				t.Fatalf("Failed() = %v", res.Failed())
			}
			if len(res.Findings) != 3 || len(res.Relevant()) != 2 {
				t.Fatalf("%d constats dont %d pertinents, attendu 3 dont 2", len(res.Findings), len(res.Relevant()))
			}
		})
	}
}

func TestNoVulnerability(t *testing.T) {
	src := project()
	src.Scan = func(context.Context, Options) ([]inventory.Package, error) {
		return []inventory.Package{{Ecosystem: "npm", Name: "unrelated", Version: "1.0.0", Location: "package-lock.json"}}, nil
	}
	res := run(t, Options{}, src)
	if res.Failed() || len(res.Findings) != 0 || res.Packages != 1 {
		t.Fatalf("échec %v, %d constats, %d paquets", res.Failed(), len(res.Findings), res.Packages)
	}
	var buf bytes.Buffer
	if err := Write(&buf, res, FormatText, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "OK : aucune") {
		t.Fatalf("texte :\n%s", buf.String())
	}
}

func TestTextShowsActions(t *testing.T) {
	res := run(t, Options{Min: store.PriorityMedium}, project())
	var buf bytes.Buffer
	if err := Write(&buf, res, FormatText, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"À faire :", "lodash", "4.17.21", "1 au-dessus du seuil", "ÉCHEC : 1 constat dépasse le seuil", "1 masquée comme bruit"} {
		if !strings.Contains(out, want) {
			t.Errorf("le texte ne contient pas %q :\n%s", want, out)
		}
	}
	// Les gestes, pas la liste des failles : l'identifiant d'une faille corrigeable n'y figure pas.
	if strings.Contains(out, "GHSA-lodash") {
		t.Errorf("le texte liste les failles plutôt que les gestes :\n%s", out)
	}
}

func TestJSON(t *testing.T) {
	res := run(t, Options{Min: store.PriorityMedium}, project())
	var buf bytes.Buffer
	if err := Write(&buf, res, FormatJSON, false); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Failed   bool `json:"failed"`
		Blocking []struct {
			VulnID string `json:"vuln_id"`
		} `json:"blocking"`
		Findings []struct {
			Relevance string `json:"relevance"`
		} `json:"findings"`
		Actions []struct {
			Title    string `json:"title"`
			Blocking bool   `json:"blocking"`
		} `json:"actions"`
		Counts struct {
			Relevant int `json:"relevant"`
			Noise    int `json:"noise"`
		} `json:"counts"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("JSON illisible : %v\n%s", err, buf.String())
	}
	if !got.Failed || len(got.Blocking) != 1 || got.Blocking[0].VulnID != "GHSA-lodash" {
		t.Fatalf("verdict : %+v", got)
	}
	if len(got.Findings) != 2 || got.Counts.Relevant != 2 || got.Counts.Noise != 1 {
		t.Fatalf("constats : %+v", got)
	}
	for _, f := range got.Findings {
		if f.Relevance != relevance.Relevant {
			t.Fatalf("bruit listé sans --all : %+v", got.Findings)
		}
	}
	blockingAction := false
	for _, a := range got.Actions {
		blockingAction = blockingAction || (a.Blocking && strings.Contains(a.Title, "lodash"))
	}
	if !blockingAction {
		t.Fatalf("aucun geste bloquant pour lodash : %+v", got.Actions)
	}
}

// TestSARIF vérifie ce que GitHub code scanning exige d'un SARIF 2.1.0.
func TestSARIF(t *testing.T) {
	res := run(t, Options{Min: store.PriorityMedium}, project())
	for _, all := range []bool{false, true} {
		var buf bytes.Buffer
		if err := Write(&buf, res, FormatSARIF, all); err != nil {
			t.Fatal(err)
		}
		levels := validSARIF(t, buf.Bytes())
		want := map[string]string{"GHSA-lodash": "error", "GHSA-express": "warning"}
		if all {
			want["GHSA-minimist"] = "note"
		}
		if len(levels) != len(want) {
			t.Fatalf("all=%v : résultats %v, attendu %v", all, levels, want)
		}
		for id, l := range want {
			if levels[id] != l {
				t.Errorf("all=%v : %s niveau %q, attendu %q", all, id, levels[id], l)
			}
		}
	}
}

// validSARIF contrôle la structure et rend le niveau de chaque résultat par règle.
func validSARIF(t *testing.T, b []byte) map[string]string {
	t.Helper()
	var log struct {
		Version string `json:"version"`
		Schema  string `json:"$schema"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID               string `json:"id"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
						HelpURI    string `json:"helpUri"`
						Properties struct {
							Tags             []string `json:"tags"`
							SecuritySeverity string   `json:"security-severity"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatalf("SARIF illisible : %v", err)
	}
	if log.Version != "2.1.0" || !strings.Contains(log.Schema, "sarif-2.1.0") || len(log.Runs) != 1 {
		t.Fatalf("en-tête SARIF : %q %q, %d runs", log.Version, log.Schema, len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name == "" {
		t.Fatal("tool.driver.name vide")
	}
	rules := map[string]bool{}
	for _, r := range run.Tool.Driver.Rules {
		if r.ID == "" || rules[r.ID] || r.ShortDescription.Text == "" || !strings.HasPrefix(r.HelpURI, "https://") {
			t.Fatalf("règle invalide ou en double : %+v", r)
		}
		if s, err := strconv.ParseFloat(r.Properties.SecuritySeverity, 64); err != nil || s <= 0 || s > 10 {
			t.Fatalf("security-severity %q", r.Properties.SecuritySeverity)
		}
		rules[r.ID] = true
	}
	levels := map[string]string{}
	for _, r := range run.Results {
		if !rules[r.RuleID] {
			t.Fatalf("résultat sans règle : %s", r.RuleID)
		}
		switch r.Level {
		case "error", "warning", "note", "none":
		default:
			t.Fatalf("niveau %q", r.Level)
		}
		if r.Message.Text == "" || len(r.Locations) == 0 || len(r.PartialFingerprints) == 0 {
			t.Fatalf("résultat incomplet : %+v", r)
		}
		loc := r.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URI != "app/package-lock.json" || loc.Region.StartLine < 1 {
			t.Fatalf("emplacement %+v", loc)
		}
		levels[r.RuleID] = r.Level
	}
	return levels
}
