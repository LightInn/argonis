package check

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Référence (--baseline) : les failles connues quand on adopte argonis check sur un dépôt déjà
// endetté. Une faille bloquante qui y figure ne fait plus échouer, elle reste listée ; seules
// les nouvelles font échouer. --write-baseline l'écrit ; elle se commite avec le dépôt, se relit
// en revue, et se réécrit quand la dette se résorbe.
//
// Une entrée désigne une faille (fiche ou l'une de ses CVE) dans un paquet d'un projet, sans sa
// version : une montée de version encore vulnérable reste connue, la même faille dans un autre
// paquet ou un autre projet est nouvelle.

// BaselineVersion : la version du format écrit.
const BaselineVersion = 1

// Baseline : le fichier de référence.
type Baseline struct {
	Version  int             `json:"version"`
	Written  string          `json:"written"` // AAAA-MM-JJ
	Argonis  string          `json:"argonis"`
	Findings []BaselineEntry `json:"findings"`
	Source   string          `json:"-"` // chemin lu
}

// BaselineEntry : une faille connue.
type BaselineEntry struct {
	Project   string   `json:"project"` // voir ProjectKey
	ID        string   `json:"id"`
	CVEs      []string `json:"cves,omitempty"`
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"` // pour mémoire : la correspondance l'ignore
}

// ReadBaseline lit un fichier de référence.
func ReadBaseline(path string) (*Baseline, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("référence %s introuvable : argonis check --write-baseline %s l'écrit", path, path)
	}
	if err != nil {
		return nil, err
	}
	var bl Baseline
	if err := json.Unmarshal(b, &bl); err != nil {
		return nil, fmt.Errorf("référence %s illisible : %w", path, err)
	}
	if bl.Version != BaselineVersion {
		return nil, fmt.Errorf("référence %s : version %d inconnue (attendue : %d)", path, bl.Version, BaselineVersion)
	}
	bl.Source = path
	return &bl, nil
}

// NewBaseline : la référence des résultats, une entrée par faille pertinente et paquet de
// chaque projet, dans un ordre stable (un diff de revue ne montre que ce qui change).
func NewBaseline(rs []*Result, now time.Time) *Baseline {
	bl := &Baseline{Version: BaselineVersion, Written: now.Format(time.DateOnly), Argonis: Version, Findings: []BaselineEntry{}}
	seen := map[string]bool{}
	for _, r := range rs {
		project := ProjectKey(r.Options)
		for _, f := range r.Relevant() {
			e := BaselineEntry{Project: project, ID: f.VulnID, CVEs: f.CVEs, Ecosystem: f.Ecosystem, Package: f.Package, Version: f.Version}
			if k := e.key(); !seen[k] {
				seen[k] = true
				bl.Findings = append(bl.Findings, e)
			}
		}
	}
	slices.SortFunc(bl.Findings, func(a, b BaselineEntry) int {
		return cmp.Or(strings.Compare(a.Project, b.Project), strings.Compare(a.Ecosystem, b.Ecosystem),
			strings.Compare(a.Package, b.Package), strings.Compare(a.ID, b.ID))
	})
	return bl
}

// Write écrit la référence (JSON indenté).
func (bl *Baseline) Write(w io.Writer) error { return encode(w, bl) }

func (e BaselineEntry) key() string {
	return e.Project + "\x00" + e.ID + "\x00" + e.Ecosystem + "\x00" + e.Package
}

// has : la faille id (ou l'une de ses CVE) est connue dans ce paquet de ce projet.
func (bl *Baseline) has(project, id string, cves []string, eco, pkg string) bool {
	if bl == nil {
		return false
	}
	return slices.ContainsFunc(bl.Findings, func(e BaselineEntry) bool {
		return e.Project == project && e.Ecosystem == eco && strings.EqualFold(e.Package, pkg) && e.matchesID(id, cves)
	})
}

func (e BaselineEntry) matchesID(id string, cves []string) bool {
	ids := append([]string{e.ID}, e.CVEs...)
	return slices.ContainsFunc(ids, func(x string) bool {
		return strings.EqualFold(x, id) || slices.ContainsFunc(cves, func(c string) bool { return strings.EqualFold(x, c) })
	})
}

// ProjectKey : le nom d'un projet dans la référence, le même en local et en CI : --name s'il est
// donné, sinon le dossier analysé relatif au dossier courant (« . », « apps/api »), ou
// l'archive d'image sans extension.
func ProjectKey(o Options) string {
	if o.Name != "" || o.Kind != KindDir {
		return DisplayName(o)
	}
	base := filepath.Clean(o.Path)
	if filepath.IsAbs(base) {
		if cwd, err := os.Getwd(); err == nil {
			if rel, err := filepath.Rel(cwd, base); err == nil && !strings.HasPrefix(rel, "..") {
				base = rel
			}
		}
	}
	return filepath.ToSlash(base)
}

// gone : les entrées de la référence pour ce projet qu'aucun constat ne désigne plus.
func (r *Result) gone() int {
	bl := r.Options.Baseline
	if bl == nil {
		return 0
	}
	project := ProjectKey(r.Options)
	n := 0
	for _, e := range bl.Findings {
		if e.Project != project {
			continue
		}
		if !slices.ContainsFunc(r.Findings, func(f *store.Finding) bool {
			return f.Ecosystem == e.Ecosystem && strings.EqualFold(f.Package, e.Package) && e.matchesID(f.VulnID, f.CVEs)
		}) {
			n++
		}
	}
	return n
}
