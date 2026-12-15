// Package collector inventorie l'hôte et ses conteneurs, les relie à Coolify
// et croise les paquets avec OSV. Il tourne en root et n'ouvre aucun port.
package collector

import (
	"context"
	"errors"
	"fmt"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/notify"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

// CoolifyAPI est la partie du client Coolify utilisée ici.
type CoolifyAPI interface {
	Resources(ctx context.Context) ([]coolify.Resource, error)
}

// OSVAPI est la partie du client OSV utilisée ici.
type OSVAPI interface {
	QueryBatch(ctx context.Context, pkgs []osv.Package) ([][]osv.Ref, error)
	GetVuln(ctx context.Context, id string) (*osvschema.Vulnerability, []byte, error)
}

// Collector orchestre une analyse sur le principal.
type Collector struct {
	Inventorier
	Store    *store.Store
	Coolify  CoolifyAPI // nil : pas de Coolify
	OSV      OSVAPI
	Node     string // nom de cette machine (par défaut : nom d'hôte)
	Version  string
	Interval time.Duration // intervalle d'inventaire, annoncé dans la liste des machines
	Intel    IntelAPI      // nil : ni KEV ni EPSS
	KEV      bool          // source KEV activée
	EPSS     bool          // source EPSS activée
	Notifier *notify.Notifier

	// Mise à jour (facultatif) : vérification de la dernière version, et lancement
	// de `argonis update` hors du service quand le dashboard le demande.
	UpdateCheck func(ctx context.Context) (string, error)
	UpdateStart func(ctx context.Context) error
}

// IntelAPI est la partie du client KEV / EPSS utilisée ici. Un champ d'adresse vide
// désactive la source correspondante.
type IntelAPI interface {
	KEVCatalog(ctx context.Context) ([]intel.KEV, error)
	Scores(ctx context.Context, cves []string) ([]intel.EPSS, error)
}

// Durées de validité des renseignements : le catalogue KEV et les scores EPSS sont
// publiés une fois par jour.
const (
	KEVMaxAge  = 12 * time.Hour
	EPSSMaxAge = 24 * time.Hour
)

// refreshIntel met à jour KEV et EPSS si besoin. Un échec n'interrompt pas l'analyse.
func (c *Collector) refreshIntel(ctx context.Context, kev, epss bool) []string {
	if c.Intel == nil {
		return nil
	}
	var warnings []string
	feeds, err := c.Store.Feeds(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	if kev && time.Since(feeds["kev"].FetchedAt) > KEVMaxAge {
		entries, err := c.Intel.KEVCatalog(ctx)
		if err == nil {
			err = c.Store.ReplaceKEV(ctx, entries)
		}
		if err != nil {
			_ = c.Store.FeedError(ctx, "kev", err.Error())
			warnings = append(warnings, "catalogue KEV : "+err.Error())
		}
	}
	if epss {
		cves, err := c.Store.CVEsForEPSS(ctx, EPSSMaxAge)
		if err == nil && len(cves) > 0 {
			var scores []intel.EPSS
			scores, err = c.Intel.Scores(ctx, cves)
			if err == nil {
				err = c.Store.SaveEPSS(ctx, cves, scores)
			}
		}
		if err != nil {
			_ = c.Store.FeedError(ctx, "epss", err.Error())
			warnings = append(warnings, "scores EPSS : "+err.Error())
		}
	}
	return warnings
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
	ctx = WithProgress(ctx, throttled(func(phase, detail string, done, total int) {
		if err := c.Store.SetScanProgress(context.WithoutCancel(ctx), id, phase, detail, done, total); err != nil {
			slog.Debug("progression", "erreur", err)
		}
	}))
	var warnings []string
	if kind == KindFull {
		warnings, err = c.Inventory(ctx)
	}
	if err == nil {
		err = c.Match(ctx)
	}
	if err == nil {
		progress(ctx, PhaseIntel, "", 0, 0)
		warnings = append(warnings, c.refreshIntel(ctx, c.KEV, c.EPSS)...)
		if c.Notifier != nil {
			if nerr := c.Notifier.Run(ctx); nerr != nil {
				warnings = append(warnings, nerr.Error())
			}
		}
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

// NodeName renvoie le nom de cette machine.
func (c *Collector) NodeName() string {
	if c.Node != "" {
		return c.Node
	}
	if c.HostName != "" {
		return c.HostName
	}
	h, _ := os.Hostname()
	return h
}

// Inventory met à jour les ressources Coolify, puis l'inventaire de cette machine.
// Les problèmes non bloquants (une image illisible, Coolify injoignable) sont renvoyés
// comme avertissements.
func (c *Collector) Inventory(ctx context.Context) ([]string, error) {
	var warnings []string
	if c.Coolify != nil {
		progress(ctx, PhaseCoolify, "", 0, 0)
		resources, err := c.Coolify.Resources(ctx)
		if err != nil {
			w := fmt.Sprintf("Coolify: %v", err)
			slog.Warn(w)
			warnings = append(warnings, w)
		} else if err := c.Store.SaveCoolifyResources(ctx, toStoreResources(resources)); err != nil {
			return warnings, err
		}
	}
	node := c.NodeName()
	r, err := c.Build(ctx, func(ctx context.Context, ids []string) ([]string, error) {
		return ingest.MissingImages(ctx, c.Store, node, ids)
	})
	if err != nil {
		return append(warnings, r.Warnings...), err
	}
	r.Node, r.Version, r.IntervalS = node, c.Version, int64(c.Interval/time.Second)
	warnings = append(warnings, r.Warnings...)
	r.Warnings = warnings
	return warnings, ingest.Apply(ctx, c.Store, node, store.RolePrimary, r)
}

func toStoreResources(rs []coolify.Resource) []store.CoolifyResource {
	out := make([]store.CoolifyResource, len(rs))
	for i, r := range rs {
		out[i] = store.CoolifyResource{ID: r.ID, UUID: r.UUID, Name: r.Name, Kind: r.Kind, Project: r.Project, FQDN: r.FQDN,
			Status: r.Status, GitRepository: r.GitRepository, GitBranch: r.GitBranch, Git: r.GitCommit}
	}
	return out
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
	progress(ctx, PhaseOSV, "", 0, len(keys))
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
		progress(ctx, PhaseVulns, "", i, len(results))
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
	// La base garde les dates à la seconde, OSV les donne avec des fractions : sans
	// arrondi, chaque fiche paraîtrait modifiée et serait retéléchargée à chaque passage.
	if known && !r.Modified.Truncate(time.Second).After(mod) {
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
	// Un redémarrage met fin à toute mise à jour en cours.
	if st, _ := c.Store.Meta(ctx, store.MetaUpdateState); st == "running" {
		_ = c.Store.SetMeta(ctx, store.MetaUpdateState, "")
	}
	var lastFail, lastCheck time.Time
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		c.updateTick(ctx, &lastCheck)
		kind, err := c.due(ctx, scanEvery, matchEvery)
		if err != nil {
			slog.Error("lecture de la base", "erreur", err)
		}
		reqKind, _ := c.Store.TakeScanRequests(ctx)
		requested := reqKind != ""
		if reqKind == KindFull || kind == "" {
			kind = reqKind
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
