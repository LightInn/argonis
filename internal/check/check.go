// Package check analyse un projet ou une image en une fois, pour une CI : inventaire,
// correspondance OSV, priorité et pertinence, puis verdict selon un seuil.
//
// Il ne réécrit rien de ce que fait le serveur : l'inventaire passe par internal/inventory,
// la correspondance par le collecteur, la priorité, la pertinence et les gestes par
// store.Findings et store.Actions, sur une base SQLite temporaire effacée à la fin.
package check

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/collector"
	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Sortes de cibles analysées.
const (
	KindDir   = "dir"   // dossier de projet (lockfiles, manifestes)
	KindImage = "image" // image enregistrée par `docker save`
)

// node : la machine fictive qui porte la cible dans la base temporaire.
const node = "check"

// imageID : l'identifiant de l'unique image de la base temporaire.
const imageID = "check"

// Options décrit une analyse.
type Options struct {
	Path string // dossier ou archive d'image
	Kind string // KindDir ou KindImage
	Name string // nom affiché ("" : tiré du chemin)
	// Min : niveau de priorité à partir duquel une faille pertinente fait échouer
	// (store.PriorityUrgent, PriorityHigh, PriorityMedium ; "" : toute priorité).
	Min string
	// KEVOnly : seules les failles exploitées en vrai (catalogue KEV) font échouer.
	KEVOnly bool
	// Exposed : le projet déployé est joignable d'Internet (+10 de priorité, comme une cible
	// qui publie un port sur le serveur).
	Exposed bool
	// Strict : toute faille pertinente au-dessus du seuil fait échouer, même sans correctif
	// publié. Par défaut, seules celles qui ont un geste (version corrigée installable) ou qui
	// sont exploitées en vrai (KEV) font échouer : une CI rouge doit pouvoir repasser au vert.
	Strict bool
	// AllowEmpty : aucun paquet trouvé n'est pas une erreur (sinon : mauvais dossier, lockfile
	// non commité, image sans paquets lisibles, et la CI resterait verte sans rien contrôler).
	AllowEmpty bool
	// Ignores : exceptions (--ignore, .argonis-ignore) ; une exception expirée ne compte plus.
	Ignores []Ignore
	// Now : date de référence des expirations (zéro : maintenant).
	Now time.Time
	// Baseline : les failles connues (--baseline) ; une faille bloquante qui y figure ne fait
	// plus échouer. nil : aucune référence.
	Baseline *Baseline
}

// Sources : d'où viennent les avis et la menace. Intel nil : ni KEV ni EPSS.
type Sources struct {
	OSV       collector.OSVAPI
	Intel     collector.IntelAPI
	KEV, EPSS bool
	// Scan remplace l'inventaire (tests) ; nil : internal/inventory.
	Scan func(ctx context.Context, o Options) ([]inventory.Package, error)
}

// Result est le résultat d'une analyse.
type Result struct {
	Options  Options
	Name     string
	Packages int
	Findings []*store.Finding // tous les constats, les plus prioritaires d'abord
	Plan     store.ActionPlan
	Blocking []*store.Finding // pertinents au-dessus du seuil : ils font échouer
	Ignored  []Ignored        // auraient fait échouer, écartés par une exception
	Known    []*store.Finding // auraient fait échouer, déjà dans la référence (--baseline)
	Expired  []Ignore         // exceptions expirées, qui ne s'appliquent plus
	Warnings []string
}

// Ignored : un constat qu'une exception empêche de faire échouer.
type Ignored struct {
	Finding *store.Finding
	Rule    *Ignore
}

// Failed indique qu'au moins une faille pertinente dépasse le seuil.
func (r *Result) Failed() bool { return len(r.Blocking) > 0 }

// Relevant : les constats pertinents.
func (r *Result) Relevant() []*store.Finding {
	var out []*store.Finding
	for _, f := range r.Findings {
		if f.Relevance == relevance.Relevant {
			out = append(out, f)
		}
	}
	return out
}

// Run analyse la cible et calcule le verdict.
func Run(ctx context.Context, o Options, src Sources) (res *Result, err error) {
	if src.OSV == nil {
		return nil, errors.New("aucun client OSV")
	}
	pkgs, err := scan(ctx, o, src)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 && !o.AllowEmpty {
		return nil, fmt.Errorf("%w dans %s : mauvais dossier, lockfile non commité (node_modules est ignoré), "+
			"ou image sans paquets lisibles ; --allow-empty accepte une analyse vide", ErrEmpty, o.Path)
	}
	tmp, err := os.MkdirTemp("", "argonis-check-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	st, err := store.Open(ctx, filepath.Join(tmp, "check.db"))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, st.Close()) }()

	res = &Result{Options: o, Name: DisplayName(o), Packages: len(pkgs)}
	if err := ingest.Apply(ctx, st, node, store.RolePrimary, reportOf(res.Name, o, pkgs)); err != nil {
		return nil, err
	}
	c := &collector.Collector{Store: st, OSV: src.OSV, Intel: src.Intel, KEV: src.KEV, EPSS: src.EPSS, Node: node}
	// Un verdict rendu sur des données incomplètes passerait une CI au vert à tort : une fiche
	// OSV manquante cache une faille, une source de priorité absente la fait passer sous le seuil.
	warnings, err := c.MatchOnce(ctx)
	if err != nil {
		return nil, fmt.Errorf("analyse incomplète, aucun verdict possible : %w", err)
	}
	if len(warnings) > 0 {
		return nil, fmt.Errorf("analyse incomplète, aucun verdict possible (désactivez une source avec ARGONIS_KEV_URL=off ou ARGONIS_EPSS_URL=off pour vous en passer) : %s",
			strings.Join(warnings, " ; "))
	}
	if res.Findings, err = st.FindingRefs(ctx, store.FindingFilter{All: true, Limit: export.NoLimit}); err != nil {
		return nil, err
	}
	if res.Plan, err = st.Actions(ctx, "", ""); err != nil {
		return nil, err
	}
	res.verdict()
	return res, nil
}

// ErrEmpty : l'analyse n'a trouvé aucun paquet.
var ErrEmpty = errors.New("aucun paquet trouvé")

// scan inventorie la cible.
func scan(ctx context.Context, o Options, src Sources) ([]inventory.Package, error) {
	if src.Scan != nil {
		return src.Scan(ctx, o)
	}
	switch o.Kind {
	case KindImage:
		return inventory.ScanImageTarball(ctx, o.Path)
	case KindDir:
		return inventory.ScanDir(ctx, o.Path)
	}
	return nil, fmt.Errorf("type de cible %q inconnu", o.Kind)
}

// DisplayName : le nom donné, sinon le dossier (ou l'archive sans extension).
func DisplayName(o Options) string {
	if o.Name != "" {
		return o.Name
	}
	p := o.Path
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	base := filepath.Base(p)
	if o.Kind == KindImage {
		base = strings.TrimSuffix(strings.TrimSuffix(base, ".gz"), ".tar")
	}
	return cmp.Or(base, "projet")
}

// reportOf présente la cible comme un conteneur que vous développez : ses dépendances sont
// les vôtres, chaque faille pertinente est un geste possible (voir store/origin.go).
func reportOf(name string, o Options, pkgs []inventory.Package) report.Report {
	out := make([]report.Package, len(pkgs))
	for i, p := range pkgs {
		out[i] = report.Package{
			Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL, Location: p.Location,
			DevOnly: p.DevOnly, LayerCmd: p.LayerCmd, Reach: p.Reach, Linked: p.Linked, Dep: p.Dep, Via: p.Via, Path: p.Path,
		}
	}
	c := report.Container{Name: name, Image: name, ImageID: imageID, State: "running", Own: true, Project: name}
	if o.Kind == KindDir {
		c.Image = ""
	}
	if o.Exposed {
		c.PublicPorts = []string{"0.0.0.0:443->443/tcp"}
	}
	return report.Report{
		Node: node, HostName: node, NoHost: true, DockerOK: true,
		Containers: []report.Container{c},
		Images:     map[string]report.Inventory{imageID: {Packages: out}},
	}
}

// Rebase refait le verdict avec une autre référence (--write-baseline : celle qui vient d'être
// écrite, pour que la sortie dise ce qui est désormais connu).
func (r *Result) Rebase(bl *Baseline) {
	r.Options.Baseline = bl
	r.verdict()
}

// verdict range les constats qui passent le seuil : bloquants, écartés par une exception, ou
// déjà connus de la référence.
func (r *Result) verdict() {
	o := r.Options
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	r.Blocking, r.Ignored, r.Known, r.Expired = nil, nil, nil, nil
	project := ProjectKey(o)
	var active []*Ignore
	for i := range o.Ignores {
		x := &o.Ignores[i]
		x.Matched = 0
		if x.Expired(now) {
			r.Expired = append(r.Expired, *x)
			continue
		}
		active = append(active, x)
	}
	for _, f := range r.Findings {
		if !o.blocks(f) {
			continue
		}
		if i := slices.IndexFunc(active, func(x *Ignore) bool { return x.Matches(f) }); i >= 0 {
			active[i].Matched++
			r.Ignored = append(r.Ignored, Ignored{Finding: f, Rule: active[i]})
			continue
		}
		if o.Baseline.has(project, f.VulnID, f.CVEs, f.Ecosystem, f.Package) {
			r.Known = append(r.Known, f)
			continue
		}
		r.Blocking = append(r.Blocking, f)
	}
}

// blocks : un constat pertinent, non écarté, qui passe le seuil et appelle un geste.
func (o Options) blocks(f *store.Finding) bool {
	if f.Relevance != relevance.Relevant || f.Dismissed() || f.Priority < store.MinPriority(o.Min) || (o.KEVOnly && !f.KEV) {
		return false
	}
	return o.Strict || f.KEV || HasAction(f)
}

// HasAction : une version corrigée est installable, donc un geste du plan corrige ce constat
// (voir store.Actions). Sans elle, le constat attend un correctif.
func HasAction(f *store.Finding) bool { return f.Stage() == store.StageAvailable }

// Rule décrit le seuil en clair.
func (o Options) Rule() string {
	var parts []string
	if o.KEVOnly {
		parts = append(parts, "exploitée en vrai (KEV)")
	}
	if o.Min != "" {
		parts = append(parts, "de priorité "+o.Min+" ou plus")
	}
	if !o.Strict && !o.KEVOnly {
		parts = append(parts, "corrigeable ou exploitée")
	}
	if len(parts) == 0 {
		return "toute faille pertinente"
	}
	return "faille pertinente " + strings.Join(parts, ", ")
}
