package check

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/store"
)

// Formats de sortie.
const (
	FormatText  = "text"
	FormatJSON  = "json"
	FormatSARIF = "sarif"
)

// Write écrit le résultat dans le format demandé. all : le bruit est listé aussi (JSON, SARIF).
func Write(w io.Writer, r *Result, format string, all bool) error {
	switch format {
	case FormatText, "":
		return writeText(w, r)
	case FormatJSON:
		return writeJSON(w, r, all)
	case FormatSARIF:
		return writeSARIF(w, r, all)
	}
	return fmt.Errorf("format %q inconnu : text, json ou sarif", format)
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
	covered := map[string]bool{}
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
		tw.action(a, block, covered)
	}
	if maint := len(r.Plan.Actions) - useful; maint > 0 {
		tw.printf("\nEntretien : %d %s que du bruit (voir --format json).\n", maint, plural(maint, "geste ne corrige", "gestes ne corrigent"))
	}
	tw.waiting(r, covered)
	for _, m := range r.Warnings {
		tw.printf("\nAvertissement : %s\n", m)
	}
	if r.Failed() {
		tw.printf("\nÉCHEC : %d %s (%s).\n", len(r.Blocking), plural(len(r.Blocking), "constat dépasse le seuil", "constats dépassent le seuil"), r.Options.Rule())
	} else {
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
func (t *textWriter) action(a *store.Action, block, covered map[string]bool) {
	mark, n := " ", 0
	for _, id := range a.Vulns {
		covered[id] = true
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
		detail += fmt.Sprintf(", %d exploitée(s) en vrai", a.Exploited)
	}
	t.printf("      %s\n", detail)
	if a.Command != "" {
		t.printf("      $ %s\n", a.Command)
	}
}

// waiting : les failles pertinentes sans geste (aucun correctif publié) ; celles qui font
// échouer sont nommées, puisqu'aucun geste ne les montre.
func (t *textWriter) waiting(r *Result, covered map[string]bool) {
	var blockers []string
	n := 0
	seen := map[string]bool{}
	block := r.blockingIDs()
	for _, f := range r.Relevant() {
		if covered[f.VulnID] || seen[f.VulnID] {
			continue
		}
		seen[f.VulnID] = true
		n++
		if block[f.VulnID] {
			blockers = append(blockers, fmt.Sprintf("%s (%s %s, priorité %d)", f.VulnID, f.Package, f.Version, f.Priority))
		}
	}
	if n == 0 {
		return
	}
	t.printf("\nEn attente d'un correctif : %d %s, rien à faire pour l'instant.\n", n, plural(n, "faille pertinente", "failles pertinentes"))
	for _, b := range blockers {
		t.printf("  ! %s\n", b)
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
	Findings  []export.Row  `json:"findings"`
	Counts    jsonCounts    `json:"counts"`
	Warnings  []string      `json:"warnings"`
}

type jsonThreshold struct {
	Min     string `json:"min"`
	KEVOnly bool   `json:"kev_only"`
	Rule    string `json:"rule"`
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
	relevant := r.Relevant()
	out := jsonResult{
		Target: r.Name, Kind: r.Options.Kind, Path: r.Options.Path, Packages: r.Packages,
		Threshold: jsonThreshold{Min: r.Options.Min, KEVOnly: r.Options.KEVOnly, Rule: r.Options.Rule()},
		Failed:    r.Failed(), Blocking: rows(r.Blocking), Actions: []jsonAction{}, Waiting: r.Plan.Waiting,
		Findings: rows(r.listed(all)),
		Counts:   jsonCounts{Relevant: len(relevant), Noise: len(r.Findings) - len(relevant)},
		Warnings: slices.Concat([]string{}, r.Warnings),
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
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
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
