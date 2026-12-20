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
	"strings"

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
	Warnings []string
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
	if err := c.Run(ctx, collector.KindMatch); err != nil {
		return nil, fmt.Errorf("correspondance : %w", err)
	}
	if res.Findings, err = st.FindingRefs(ctx, store.FindingFilter{All: true, Limit: export.NoLimit}); err != nil {
		return nil, err
	}
	if res.Plan, err = st.Actions(ctx, "", ""); err != nil {
		return nil, err
	}
	if scans, err := st.Scans(ctx, 1); err == nil && len(scans) > 0 && scans[0].Message != "" {
		res.Warnings = append(res.Warnings, scans[0].Message)
	}
	res.Blocking = blocking(res.Findings, o)
	return res, nil
}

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
			DevOnly: p.DevOnly, LayerCmd: p.LayerCmd, Reach: p.Reach, Linked: p.Linked, Dep: p.Dep, Via: p.Via,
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

// blocking : les constats pertinents, non écartés, qui passent le seuil.
func blocking(found []*store.Finding, o Options) []*store.Finding {
	limit := store.MinPriority(o.Min)
	var out []*store.Finding
	for _, f := range found {
		if f.Relevance != relevance.Relevant || f.Dismissed() || f.Priority < limit || (o.KEVOnly && !f.KEV) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// Rule décrit le seuil en clair.
func (o Options) Rule() string {
	var parts []string
	if o.KEVOnly {
		parts = append(parts, "exploitée en vrai (KEV)")
	}
	if o.Min != "" {
		parts = append(parts, "de priorité "+o.Min+" ou plus")
	}
	if len(parts) == 0 {
		return "toute faille pertinente"
	}
	return "faille pertinente " + strings.Join(parts, ", ")
}
