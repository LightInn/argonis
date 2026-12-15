// Package collector inventorie l'hôte et ses conteneurs, les relie à Coolify
// et croise les paquets avec OSV. Il tourne en root et n'ouvre aucun port.
package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

// DockerAPI est la partie du client Docker utilisée ici.
type DockerAPI interface {
	Containers(ctx context.Context) ([]docker.Container, error)
	SaveImage(ctx context.Context, imageID, dir string) (string, error)
}

// CoolifyAPI est la partie du client Coolify utilisée ici.
type CoolifyAPI interface {
	Resources(ctx context.Context) ([]coolify.Resource, error)
}

// OSVAPI est la partie du client OSV utilisée ici.
type OSVAPI interface {
	QueryBatch(ctx context.Context, pkgs []osv.Package) ([][]osv.Ref, error)
	GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error)
}

// Collector orchestre une analyse.
type Collector struct {
	Store    *store.Store
	Docker   DockerAPI  // nil : pas de conteneurs
	Coolify  CoolifyAPI // nil : pas de Coolify
	OSV      OSVAPI
	HostRoot string
	HostName string
	TmpDir   string

	// Remplaçables dans les tests.
	ScanHost  func(ctx context.Context, root string) ([]inventory.Package, error)
	ScanImage func(ctx context.Context, tarPath string) ([]inventory.Package, error)
}

// Kinds d'exécution.
const (
	KindFull  = "full"
	KindMatch = "match"
)

// Run exécute une analyse et l'inscrit dans l'historique.
func (c *Collector) Run(ctx context.Context, kind string) error {
	id, err := c.Store.StartScan(ctx, kind)
	if err != nil {
		return err
	}
	start := time.Now()
	var warnings []string
	if kind == KindFull {
		warnings, err = c.Inventory(ctx)
	}
	if err == nil {
		err = c.Match(ctx)
	}
	status, msg := "ok", strings.Join(warnings, " ; ")
	if err != nil {
		status, msg = "error", strings.Join(append([]string{err.Error()}, warnings...), " ; ")
	}
	// Contexte indépendant : l'historique doit être clos même à l'arrêt du service.
	if ferr := c.Store.FinishScan(context.WithoutCancel(ctx), id, status, msg); ferr != nil && err == nil {
		err = ferr
	}
	slog.Info("analyse terminée", "type", kind, "statut", status, "durée", time.Since(start).Round(time.Second), "message", msg)
	return err
}

// Inventory met à jour les cibles et leurs paquets. Les problèmes non bloquants
// (une image illisible, Coolify injoignable) sont renvoyés comme avertissements.
func (c *Collector) Inventory(ctx context.Context) ([]string, error) {
	var warnings []string
	warn := func(format string, a ...any) {
		w := fmt.Sprintf(format, a...)
		slog.Warn(w)
		warnings = append(warnings, w)
	}

	scanHost := c.ScanHost
	if scanHost == nil {
		scanHost = inventory.ScanHost
	}
	scanImage := c.ScanImage
	if scanImage == nil {
		scanImage = inventory.ScanImageTarball
	}

	// 1. Hôte
	hostName := c.HostName
	if hostName == "" {
		hostName, _ = os.Hostname()
	}
	targets := []store.Target{{ID: "host", Kind: "host", Name: hostName, Source: "host", State: "running"}}
	pkgs, err := scanHost(ctx, c.HostRoot)
	if err != nil {
		if ctx.Err() != nil {
			return warnings, ctx.Err()
		}
		warn("inventaire de l'hôte: %v", err)
		_ = c.Store.ReplacePackages(ctx, "host", nil, err.Error())
	} else if err := c.Store.ReplacePackages(ctx, "host", toStore(pkgs), ""); err != nil {
		return warnings, err
	}

	// 2. Coolify
	var resources []coolify.Resource
	if c.Coolify != nil {
		if resources, err = c.Coolify.Resources(ctx); err != nil {
			warn("Coolify: %v", err)
		}
	}

	// 3. Conteneurs, une analyse par image distincte
	if c.Docker != nil {
		containers, err := c.Docker.Containers(ctx)
		if err != nil {
			// Sans liste, on ne touche pas aux cibles existantes : elles ne doivent pas disparaître.
			return warnings, err
		}
		done := map[string]bool{}
		for _, ct := range containers {
			if ctx.Err() != nil {
				return warnings, ctx.Err()
			}
			source := "image:" + ct.ImageID
			t := store.Target{
				ID:          "container:" + StableName(ct.Name),
				Kind:        "container",
				Name:        ct.Name,
				Image:       ct.Image,
				Source:      source,
				State:       ct.State,
				PublicPorts: ct.PublicPorts,
				Platform:    coolify.IsPlatform(ct.Name),
			}
			if r, ok := coolify.Match(ct.Name, ct.Labels, resources); ok {
				t.CoolifyUUID, t.CoolifyName, t.CoolifyKind = r.UUID, r.Name, r.Kind
				t.CoolifyProject, t.CoolifyFQDN = r.Project, r.FQDN
				if r.GitRepository != "" {
					t.CoolifyGit = strings.TrimSpace(r.GitRepository + " " + r.GitBranch + " " + shortSHA(r.GitCommit))
				}
			}
			targets = append(targets, t)
			if done[source] {
				continue
			}
			done[source] = true
			if ok, err := c.Store.HasSource(ctx, source); err != nil {
				return warnings, err
			} else if ok {
				continue // image déjà inventoriée : une image ne change pas
			}
			if err := c.scanImage(ctx, ct, source, scanImage); err != nil {
				if ctx.Err() != nil {
					return warnings, ctx.Err()
				}
				warn("image %s (%s): %v", ct.Image, ct.Name, err)
				_ = c.Store.ReplacePackages(ctx, source, nil, err.Error())
			}
		}
	}

	if err := c.Store.SyncTargets(ctx, targets); err != nil {
		return warnings, err
	}
	return warnings, c.Store.PruneSources(ctx)
}

func (c *Collector) scanImage(ctx context.Context, ct docker.Container, source string,
	scan func(context.Context, string) ([]inventory.Package, error)) error {
	slog.Info("inventaire d'image", "image", ct.Image, "id", ct.ImageID)
	if err := os.MkdirAll(c.TmpDir, 0o700); err != nil {
		return err
	}
	tar, err := c.Docker.SaveImage(ctx, ct.ImageID, c.TmpDir)
	if err != nil {
		return err
	}
	defer os.Remove(tar)
	pkgs, err := scan(ctx, tar)
	if err != nil {
		return err
	}
	return c.Store.ReplacePackages(ctx, source, toStore(pkgs), "")
}

// Match interroge OSV pour tous les paquets connus et met à jour les failles.
func (c *Collector) Match(ctx context.Context) error {
	keys, err := c.Store.UniquePackages(ctx)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	query := make([]osv.Package, len(keys))
	for i, k := range keys {
		query[i] = osv.Package{Ecosystem: k.Ecosystem, Name: k.Name, Version: k.Version}
	}
	results, err := c.OSV.QueryBatch(ctx, query)
	if err != nil {
		return fmt.Errorf("correspondance OSV: %w", err)
	}

	vulns := map[string]*osvschema.Vulnerability{}
	var fetchErrs []error
	for i, refs := range results {
		var pvs []store.PkgVuln
		for _, r := range refs {
			v, err := c.vuln(ctx, r, vulns)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				fetchErrs = append(fetchErrs, err)
				continue
			}
			if v == nil || v.GetWithdrawn() != nil {
				continue
			}
			pvs = append(pvs, store.PkgVuln{VulnID: r.ID, Fixed: osv.FixedVersion(v, query[i])})
		}
		if err := c.Store.SetPackageVulns(ctx, keys[i], pvs); err != nil {
			return err
		}
	}
	if len(fetchErrs) > 0 {
		return fmt.Errorf("%d fiches OSV non récupérées, dont: %w", len(fetchErrs), fetchErrs[0])
	}
	return nil
}

// vuln renvoie la fiche d'une faille, depuis la base si elle est à jour, sinon depuis OSV.
func (c *Collector) vuln(ctx context.Context, r osv.Ref, cache map[string]*osvschema.Vulnerability) (*osvschema.Vulnerability, error) {
	if v, ok := cache[r.ID]; ok {
		return v, nil
	}
	mod, known, err := c.Store.VulnModified(ctx, r.ID)
	if err != nil {
		return nil, err
	}
	if known && !r.Modified.After(mod) {
		sv, err := c.Store.GetVuln(ctx, r.ID)
		if err == nil {
			if v, err := osv.ParseVuln([]byte(sv.Raw)); err == nil {
				cache[r.ID] = v
				return v, nil
			}
		}
	}
	v, raw, err := c.OSV.GetVuln(ctx, r.ID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.ID, err)
	}
	sev, score := osv.Severity(v)
	var refs []string
	for _, ref := range v.GetReferences() {
		if u := ref.GetUrl(); u != "" {
			refs = append(refs, u)
		}
	}
	sv := store.Vuln{
		ID:         v.GetId(),
		Summary:    v.GetSummary(),
		Details:    v.GetDetails(),
		Severity:   sev,
		Score:      score,
		CVEs:       osv.CVEs(v),
		Published:  v.GetPublished().AsTime(),
		Modified:   v.GetModified().AsTime(),
		References: refs,
		Raw:        string(raw),
	}
	if sv.ID == "" {
		sv.ID = r.ID
	}
	if v.GetPublished() == nil {
		sv.Published = time.Time{}
	}
	if err := c.Store.UpsertVuln(ctx, sv); err != nil {
		return nil, err
	}
	cache[r.ID] = v
	return v, nil
}

// Loop exécute les analyses à intervalle régulier et à la demande du dashboard.
// Une analyse en échec n'est retentée qu'au bout de retryDelay.
func (c *Collector) Loop(ctx context.Context, scanEvery, matchEvery time.Duration) error {
	const tick = 10 * time.Second
	const retryDelay = 10 * time.Minute
	if err := c.Store.MarkInterrupted(ctx); err != nil {
		return err
	}
	var lastFail time.Time
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		kind, err := c.due(ctx, scanEvery, matchEvery)
		if err != nil {
			slog.Error("lecture de la base", "erreur", err)
		}
		requested, _ := c.Store.TakeScanRequests(ctx)
		if requested {
			kind = KindFull
		}
		if kind != "" && (requested || time.Since(lastFail) > retryDelay) {
			if err := c.Run(ctx, kind); err != nil {
				if errors.Is(err, context.Canceled) {
					return nil
				}
				lastFail = time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

func (c *Collector) due(ctx context.Context, scanEvery, matchEvery time.Duration) (string, error) {
	full, err := c.Store.LastSuccess(ctx, KindFull)
	if err != nil {
		return "", err
	}
	if time.Since(full) >= scanEvery {
		return KindFull, nil
	}
	match, err := c.Store.LastSuccess(ctx, KindMatch)
	if err != nil {
		return "", err
	}
	if time.Since(match) >= matchEvery {
		return KindMatch, nil
	}
	return "", nil
}

var timestampSuffix = regexp.MustCompile(`-\d{6,}$`)

// StableName retire le suffixe horodaté que Coolify ajoute à chaque déploiement
// ("<uuid>-123456789"), pour qu'une application garde la même cible d'un déploiement à l'autre.
func StableName(name string) string {
	return timestampSuffix.ReplaceAllString(name, "")
}

func shortSHA(s string) string {
	if len(s) > 12 && s != "HEAD" {
		return "@" + s[:12]
	}
	if s != "" && s != "HEAD" {
		return "@" + s
	}
	return ""
}

func toStore(pkgs []inventory.Package) []store.Pkg {
	out := make([]store.Pkg, len(pkgs))
	for i, p := range pkgs {
		out[i] = store.Pkg{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL, Location: p.Location}
	}
	return out
}
