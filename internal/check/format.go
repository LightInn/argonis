package check

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/store"
)

// Formats de sortie.
const (
	FormatText  = "text"
	FormatJSON  = "json"
	FormatSARIF = "sarif"
	// FormatCodeQuality : rapport Code Quality de GitLab (voir codequality.go).
	FormatCodeQuality = "codequality"
)

// Formats : les formats de sortie, pour les messages d'erreur.
const Formats = "text, json, sarif ou codequality"

// Write écrit le résultat dans le format demandé. all : le bruit est listé aussi (JSON, SARIF).
func Write(w io.Writer, r *Result, format string, all bool) error {
	switch format {
	case FormatText, "":
		return writeText(w, r)
	case FormatJSON:
		return writeJSON(w, r, all)
	case FormatSARIF:
		return writeSARIF(w, r, all)
	case FormatCodeQuality:
		return writeCodeQuality(w, []*Result{r}, all)
	}
	return fmt.Errorf("format %q inconnu : "+Formats, format)
}

// WriteAll écrit les résultats de plusieurs projets d'un même dépôt : un seul résultat s'écrit
// comme avec Write ; plusieurs, le texte les met l'un après l'autre avec un bilan, le JSON en
// fait une liste, le SARIF une seule exécution (une règle par faille, les emplacements disent
// le projet), qu'un dépôt publie en un envoi.
func WriteAll(w io.Writer, rs []*Result, format string, all bool) error {
	if len(rs) == 1 {
		return Write(w, rs[0], format, all)
	}
	switch format {
	case FormatText, "":
		return writeTexts(w, rs)
	case FormatJSON:
		out := make([]jsonResult, len(rs))
		for i, r := range rs {
			out[i] = jsonOf(r, all)
		}
		return encode(w, out)
	case FormatSARIF:
		run := newSARIFRun()
		rules := map[string]bool{}
		for _, r := range rs {
			r.addSARIF(&run, rules, all)
		}
		return encode(w, sarifLog{Version: sarifVersion, Schema: sarifSchema, Runs: []sarifRun{run}})
	case FormatCodeQuality:
		return writeCodeQuality(w, rs, all)
	}
	return fmt.Errorf("format %q inconnu : "+Formats, format)
}

// writeTexts : chaque projet, puis le bilan.
func writeTexts(w io.Writer, rs []*Result) error {
	var failed []string
	for i, r := range rs {
		if i > 0 {
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		if err := writeText(w, r); err != nil {
			return err
		}
		if r.Failed() {
			failed = append(failed, r.Name)
		}
	}
	tw := &textWriter{w: w}
	if len(failed) > 0 {
		tw.printf("\nBilan : %d %s sur %d au-dessus du seuil : %s.\n", len(failed), plural(len(failed), "projet", "projets"), len(rs), strings.Join(failed, ", "))
	} else {
		tw.printf("\nBilan : %d projets, aucun au-dessus du seuil.\n", len(rs))
	}
	return tw.err
}

func encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// listed : les constats à lister (pertinents, ou tous avec all).
func (r *Result) listed(all bool) []*store.Finding {
	if all {
		return r.Findings
	}
	return r.Relevant()
}

// blockingIDs : les failles qui font échouer.
func (r *Result) blockingIDs() map[string]bool {
	ids := make(map[string]bool, len(r.Blocking))
	for _, f := range r.Blocking {
		ids[f.VulnID] = true
	}
	return ids
}

// ---- Texte : les gestes, pas une liste de failles ----

func writeText(w io.Writer, r *Result) error {
	tw := &textWriter{w: w}
	relevant := r.Relevant()
	tw.printf("Argonis check : %s (%d paquets)\n", r.Name, r.Packages)
	noise := len(r.Findings) - len(relevant)
	tw.printf("%d %s, %d %s comme bruit (probablement hors d'atteinte ou non utilisées).\n",
		len(relevant), plural(len(relevant), "faille pertinente", "failles pertinentes"), noise, plural(noise, "masquée", "masquées"))
	block := r.blockingIDs()
	useful := 0
	for i := range r.Plan.Actions {
		a := &r.Plan.Actions[i]
		if a.Relevant == 0 {
			continue
		}
		if useful == 0 {
			tw.printf("\nÀ faire :\n")
		}
		useful++
		tw.action(a, block)
	}
	if maint := len(r.Plan.Actions) - useful; maint > 0 {
		tw.printf("\nEntretien : %d %s que du bruit (voir --format json).\n", maint, plural(maint, "geste ne corrige", "gestes ne corrigent"))
	}
	tw.waiting(r)
	tw.ignored(r)
	tw.known(r)
	for _, m := range r.Warnings {
		tw.printf("\nAvertissement : %s\n", m)
	}
	switch {
	case r.Failed() && r.Options.Baseline != nil:
		tw.printf("\nÉCHEC : %d %s (%s), hors de la référence.\n", len(r.Blocking), plural(len(r.Blocking), "nouveau constat dépasse le seuil", "nouveaux constats dépassent le seuil"), r.Options.Rule())
	case r.Failed():
		tw.printf("\nÉCHEC : %d %s (%s).\n", len(r.Blocking), plural(len(r.Blocking), "constat dépasse le seuil", "constats dépassent le seuil"), r.Options.Rule())
	case r.Options.Baseline != nil:
		tw.printf("\nOK : aucune nouvelle %s.\n", r.Options.Rule())
	default:
		tw.printf("\nOK : aucune %s.\n", r.Options.Rule())
	}
	return tw.err
}

type textWriter struct {
	w   io.Writer
	err error
}

func (t *textWriter) printf(format string, a ...any) {
	if t.err == nil {
		_, t.err = fmt.Fprintf(t.w, format, a...)
	}
}

// action écrit un geste ; « ! » marque ceux qui corrigent une faille bloquante.
func (t *textWriter) action(a *store.Action, block map[string]bool) {
	mark, n := " ", 0
	for _, id := range a.Vulns {
		if block[id] {
			n++
		}
	}
	if n > 0 {
		mark = "!"
	}
	t.printf("  %s %s\n", mark, a.Title)
	detail := fmt.Sprintf("corrige %d %s, dont %d %s", a.Fixes, plural(a.Fixes, "faille", "failles"), a.Relevant, plural(a.Relevant, "pertinente", "pertinentes"))
	if n > 0 {
		detail += fmt.Sprintf(", %d au-dessus du seuil", n)
	}
	if a.Exploited > 0 {
		detail += fmt.Sprintf(", %d %s en vrai", a.Exploited, plural(a.Exploited, "exploitée", "exploitées"))
	}
	t.printf("      %s\n", detail)
	if a.Command != "" {
		t.printf("      $ %s\n", a.Command)
	}
}

// Waiting : les constats pertinents sans geste (aucune version corrigée installable), un par
// faille et paquet. Le texte et le JSON (« waiting ») comptent les mêmes.
func (r *Result) Waiting() []*store.Finding {
	var out []*store.Finding
	seen := map[string]bool{}
	for _, f := range r.Relevant() {
		k := f.VulnID + "\x00" + f.Ecosystem + "\x00" + f.Package + "\x00" + f.Version
		if HasAction(f) || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// waiting : les failles pertinentes sans geste ; celles qui font échouer (exploitées, ou toutes
// avec --strict) sont nommées, puisqu'aucun geste ne les montre.
func (t *textWriter) waiting(r *Result) {
	waiting := r.Waiting()
	if len(waiting) == 0 {
		return
	}
	n := len(waiting)
	t.printf("\nEn attente d'un correctif : %d %s, rien à installer pour l'instant.\n", n, plural(n, "faille pertinente", "failles pertinentes"))
	for _, f := range waiting {
		if !slices.Contains(r.Blocking, f) {
			continue
		}
		kev := ""
		if f.KEV {
			kev = ", exploitée en vrai"
		}
		t.printf("  ! %s (%s %s, priorité %d%s)\n", f.VulnID, f.Package, f.Version, f.Priority, kev)
	}
}

// ignored : les exceptions appliquées, et celles qui ont expiré.
func (t *textWriter) ignored(r *Result) {
	if len(r.Ignored) > 0 {
		t.printf("\nÉcartées par une exception : %d.\n", len(r.Ignored))
		for _, x := range r.Ignored {
			until := ""
			if !x.Rule.Expires.IsZero() {
				until = ", jusqu'au " + x.Rule.Expires.Format(time.DateOnly)
			}
			t.printf("  - %s (%s %s) : %s [%s%s]\n", x.Finding.VulnID, x.Finding.Package, x.Finding.Version, x.Rule.Reason, x.Rule.Source, until)
		}
	}
	for _, x := range r.Expired {
		t.printf("\nException expirée le %s, elle ne s'applique plus : %s [%s]\n", x.Expires.Format(time.DateOnly), x.ID, x.Source)
	}
}

// known : les constats bloquants déjà dans la référence, et ce qu'elle désigne qui a disparu.
func (t *textWriter) known(r *Result) {
	if r.Options.Baseline == nil {
		return
	}
	if n := len(r.Known); n > 0 {
		t.printf("\nDéjà dans la référence (%s) : %d %s le seuil sans faire échouer, à résorber.\n", r.Options.Baseline.Source, n, plural(n, "constat dépasse", "constats dépassent"))
	}
	if n := r.gone(); n > 0 {
		t.printf("\nRésorbées : %d %s de la référence ne %s plus ; --write-baseline la met à jour.\n", n, plural(n, "faille", "failles"), plural(n, "se trouve", "se trouvent"))
	}
}

func plural(n int, one, many string) string {
	if n > 1 {
		return many
	}
	return one
}

// ---- JSON ----

type jsonResult struct {
	Target    string        `json:"target"`
	Kind      string        `json:"kind"`
	Path      string        `json:"path"`
	Packages  int           `json:"packages"`
	Threshold jsonThreshold `json:"threshold"`
	Failed    bool          `json:"failed"`
	Blocking  []export.Row  `json:"blocking"`
	Actions   []jsonAction  `json:"actions"`
	Waiting   int           `json:"waiting"`
	Ignored   []jsonIgnored `json:"ignored"`
	Known     []export.Row  `json:"known"`             // bloquants déjà dans la référence (--baseline)
	Resolved  int           `json:"baseline_resolved"` // failles de la référence qui ont disparu
	Expired   []Ignore      `json:"expired_ignores"`
	Findings  []export.Row  `json:"findings"`
	Counts    jsonCounts    `json:"counts"`
	Warnings  []string      `json:"warnings"`
}

type jsonThreshold struct {
	Min     string `json:"min"`
	KEVOnly bool   `json:"kev_only"`
	Strict  bool   `json:"strict"`
	Rule    string `json:"rule"`
}

type jsonIgnored struct {
	Ignore  Ignore     `json:"ignore"`
	Finding export.Row `json:"finding"`
}

type jsonCounts struct {
	Relevant int `json:"relevant"`
	Noise    int `json:"noise"`
}

type jsonAction struct {
	Kind      string   `json:"kind"`
	Title     string   `json:"title"`
	Package   string   `json:"package,omitempty"`
	From      string   `json:"from,omitempty"`
	To        string   `json:"to,omitempty"`
	Fixes     int      `json:"fixes"`
	Relevant  int      `json:"relevant"`
	Exploited int      `json:"exploited"`
	Urgent    bool     `json:"urgent"`
	Blocking  bool     `json:"blocking"`
	Priority  int      `json:"priority"`
	Vulns     []string `json:"vulns"`
	Steps     []string `json:"steps"`
	Command   string   `json:"command,omitempty"`
}

func writeJSON(w io.Writer, r *Result, all bool) error {
	return encode(w, jsonOf(r, all))
}

func jsonOf(r *Result, all bool) jsonResult {
	relevant := r.Relevant()
	out := jsonResult{
		Target: r.Name, Kind: r.Options.Kind, Path: r.Options.Path, Packages: r.Packages,
		Threshold: jsonThreshold{Min: r.Options.Min, KEVOnly: r.Options.KEVOnly, Strict: r.Options.Strict, Rule: r.Options.Rule()},
		Failed:    r.Failed(), Blocking: rows(r.Blocking), Actions: []jsonAction{}, Waiting: len(r.Waiting()),
		Ignored: []jsonIgnored{}, Expired: slices.Concat([]Ignore{}, r.Expired), Known: rows(r.Known), Resolved: r.gone(),
		Findings: rows(r.listed(all)),
		Counts:   jsonCounts{Relevant: len(relevant), Noise: len(r.Findings) - len(relevant)},
		Warnings: slices.Concat([]string{}, r.Warnings),
	}
	for _, x := range r.Ignored {
		out.Ignored = append(out.Ignored, jsonIgnored{Ignore: *x.Rule, Finding: export.FromFinding(x.Finding)})
	}
	block := r.blockingIDs()
	for i := range r.Plan.Actions {
		a := &r.Plan.Actions[i]
		out.Actions = append(out.Actions, jsonAction{
			Kind: a.Kind, Title: a.Title, Package: a.Package, From: a.From, To: a.To, Fixes: a.Fixes, Relevant: a.Relevant,
			Exploited: a.Exploited, Urgent: a.Urgent, Priority: a.Priority, Command: a.Command,
			Blocking: slices.ContainsFunc(a.Vulns, func(id string) bool { return block[id] }),
			Vulns:    slices.Concat([]string{}, a.Vulns), Steps: slices.Concat([]string{}, a.Steps),
		})
	}
	return out
}

func rows(found []*store.Finding) []export.Row {
	out := make([]export.Row, len(found))
	for i, f := range found {
		out[i] = export.FromFinding(f)
	}
	return out
}

// location : l'emplacement d'un paquet tel qu'un dépôt le voit, depuis le dossier courant
// (celui de la CI) : le dossier analysé est ajouté devant le chemin du lockfile.
func (r *Result) location(f *store.Finding) string {
	loc := ""
	if len(f.Locations) > 0 {
		loc = strings.TrimPrefix(f.Locations[0], "/")
	}
	if r.Options.Kind != KindDir {
		return loc
	}
	base := filepath.Clean(r.Options.Path)
	if filepath.IsAbs(base) {
		cwd, err := os.Getwd()
		if err != nil {
			return loc
		}
		rel, err := filepath.Rel(cwd, base)
		if err != nil || strings.HasPrefix(rel, "..") {
			return loc
		}
		base = rel
	}
	if base == "." {
		return loc
	}
	return filepath.ToSlash(base) + "/" + loc
}
