// Package collector inventorie l'hôte et ses conteneurs, les relie à Coolify
// et croise les paquets avec OSV. Il tourne en root et n'ouvre aucun port.
package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LightInn/argonis/internal/feeds"
	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/notify"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/intrusion"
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
	NVD      NVDAPI        // nil : pas de score du NIST pour les avis qui n'en ont pas
	Feeds    FeedAPI       // flux de veille (pré-annonces)
	FeedURLs []string
	KEV      bool // source KEV activée
	EPSS     bool // source EPSS activée
	Notifier *notify.Notifier
	// PatchAlerts : signaler les correctifs devenus disponibles. Le journal des correctifs
	// est tenu dans tous les cas, même sans destination d'alerte.
	PatchAlerts bool
	Sources     []MachineSource // machines en plus de l'hôte local (Incus…)
	Workers     int             // téléchargements de fiches OSV en parallèle (0 : DefaultWorkers)

	// Réglages modifiables à chaud : Reload est appelée avant chaque tour et met à jour
	// les champs ci-dessus (Coolify, KEV, EPSS, Notifier, Interval) ainsi que ceux-ci.
	Reload     func(ctx context.Context) error
	ScanEvery  time.Duration // intervalle d'inventaire (0 : celui donné à Loop)
	MatchEvery time.Duration // intervalle de corrélation (0 : celui donné à Loop)
	AutoUpdate bool          // installer seul les nouvelles versions

	// Contrôles d'intrusion (voir intrusion.go) : relus à chaque tour comme les autres réglages.
	IntrusionEvery    time.Duration                          // 0 : désactivé
	IntrusionHour     int                                    // heure creuse de lancement (0 à 23)
	IntrusionAlertMin string                                 // gravité minimale d'une alerte : critique, haute ou moyenne
	IntrusionLocal    bool                                   // contrôler aussi l'hôte local (faux dans un cluster : on n'y lirait que le conteneur)
	IntrusionChecks   []intrusion.Check                      // nil : intrusion.Stage1()
	IntrusionBudget   time.Duration                          // temps maximal par machine (0 : 10 min)
	IntrusionRate     struct{ FilesPerSec, BytesPerSec int } // débit maximal (tout à 0 : 50 fichiers/s, 5 Mio/s ; négatif : sans limite)
	IntrusionPause    time.Duration                          // pause entre deux machines (0 : 2 s ; négatif : aucune)
	intrusionBusy     atomic.Bool                            // un passage est en cours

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

// FeedAPI lit un flux de veille (voir internal/feeds).
type FeedAPI interface {
	Fetch(ctx context.Context, url string) ([]feeds.Item, error)
}

// FeedsEvery : les flux de veille sont relus toutes les 30 min.
const FeedsEvery = 30 * time.Minute

// refreshFeeds lit les flux de veille et rapproche leurs nouvelles entrées de l'inventaire.
func (c *Collector) refreshFeeds(ctx context.Context) []string {
	if c.Feeds == nil || len(c.FeedURLs) == 0 {
		return nil
	}
	known, err := c.Store.Feeds(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	if time.Since(known["veille"].FetchedAt) < FeedsEvery {
		return nil
	}
	names, err := c.Store.InventoryNames(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	var warnings []string
	total := 0
	for _, u := range c.FeedURLs {
		items, err := c.Feeds.Fetch(ctx, u)
		if err != nil {
			warnings = append(warnings, "veille "+u+" : "+err.Error())
			continue
		}
		as := make([]store.Announcement, 0, len(items))
		for _, it := range items {
			as = append(as, store.Announcement{
				ID: it.ID, Title: it.Title, Link: it.Link, Summary: it.Summary, Published: it.Published,
				Matches: feeds.Match(it, names),
			})
		}
		n, err := c.Store.SaveAnnouncements(ctx, u, as)
		if err != nil {
			return append(warnings, err.Error())
		}
		total += n
	}
	if len(warnings) > 0 && len(warnings) == len(c.FeedURLs) {
		_ = c.Store.FeedError(ctx, "veille", strings.Join(warnings, " ; "))
		return warnings
	}
	_ = c.Store.FeedOK(ctx, "veille", total)
	return warnings
}

// NVDAPI lit les scores CVSS du NIST (voir intel.NVD).
type NVDAPI interface {
	Batch() int
	Score(ctx context.Context, cve string) (intel.CVSS, error)
}

// NVDRecheck : une CVE que le NIST n'a pas encore notée est redemandée toutes les 2 h.
const NVDRecheck = 2 * time.Hour

// refreshNVD complète, par petits lots, la sévérité des failles dont l'avis OSV n'a
// pas de score CVSS.
func (c *Collector) refreshNVD(ctx context.Context) []string {
	if c.NVD == nil {
		return nil
	}
	cves, err := c.Store.CVEsForNVD(ctx, NVDRecheck, c.NVD.Batch())
	if err != nil || len(cves) == 0 {
		if err != nil {
			return []string{"NVD : " + err.Error()}
		}
		return nil
	}
	var got []intel.CVSS
	var failed error
	for _, cve := range cves {
		sc, err := c.NVD.Score(ctx, cve)
		if err != nil {
			failed = err // limite de débit atteinte ou NIST indisponible : la suite au prochain tour
			break
		}
		got = append(got, sc)
	}
	if err := c.Store.SaveNVD(ctx, got); err != nil {
		return []string{"NVD : " + err.Error()}
	}
	if failed != nil {
		_ = c.Store.FeedError(ctx, "nvd", failed.Error())
		return []string{"NVD : " + failed.Error()}
	}
	return nil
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
	known, err := c.Store.Feeds(ctx)
	if err != nil {
		return []string{err.Error()}
	}
	if kev && time.Since(known["kev"].FetchedAt) > KEVMaxAge {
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
	pctx := ctx      // contexte des lectures d'après-scan (instantané partagé une fois les données à jour)
	complete := true // une image illisible garde ses paquets précédents : seul un rapprochement partiel compte
	if err == nil {
		err = c.Match(ctx)
		var partial *PartialError
		if errors.As(err, &partial) {
			warnings = append(warnings, partial.Error())
			complete, err = false, nil
		}
	}
	if err == nil {
		progress(ctx, PhaseIntel, "", 0, 0)
		warnings = append(warnings, c.refreshIntel(ctx, c.KEV, c.EPSS)...)
		warnings = append(warnings, c.refreshNVD(ctx)...)
		warnings = append(warnings, c.refreshFeeds(ctx)...)
		// Les données sont à jour : alertes, correctifs et historique lisent tous les constats,
		// un seul instantané les sert (il se recalcule seul si une écriture le change).
		pctx = c.Store.PinSnapshot(ctx)
		if c.Notifier != nil {
			if nerr := c.Notifier.Run(pctx); nerr != nil {
				warnings = append(warnings, nerr.Error())
			}
			if nerr := c.Notifier.Announcements(ctx); nerr != nil {
				warnings = append(warnings, nerr.Error())
			}
		}
		if nerr := notify.WatchPatches(pctx, c.Store, c.Notifier, c.PatchAlerts, time.Now()); nerr != nil {
			warnings = append(warnings, "correctifs : "+nerr.Error())
		}
	}
	// Après un rapprochement partiel, une faille absente peut n'être qu'une faille pas vue :
	// l'historique attend l'analyse suivante pour ne pas inscrire de fausses corrections.
	if err == nil && complete {
		if herr := c.Store.RecordHistory(pctx); herr != nil {
			warnings = append(warnings, "historique : "+herr.Error())
		}
	}
	status, msg := "ok", strings.Join(warnings, " ; ")
	if err != nil {
		status, msg = stateError, strings.Join(append([]string{err.Error()}, warnings...), " ; ")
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
	warnings, err := c.inventoryMachine(ctx, c.NodeName(), &c.Inventorier, warnings)
	if err != nil {
		return warnings, err
	}
	for _, src := range c.Sources {
		machines, w, err := src.Machines(ctx, c.NodeName(), c.Inventorier)
		warnings = append(warnings, w...)
		if err != nil {
			warnings = append(warnings, err.Error())
		} else {
			listed := map[string]bool{}
			for _, m := range machines {
				listed[m.Name] = true
			}
			gone, err := c.Store.ForgetMachines(ctx, c.NodeName()+".", listed)
			if err != nil {
				return warnings, err
			}
			for _, n := range gone {
				slog.Info("machine retirée (instance arrêtée ou supprimée)", "machine", n)
			}
		}
		for _, m := range machines {
			if ctx.Err() != nil {
				return warnings, ctx.Err()
			}
			// L'échec d'une machine n'arrête pas les autres.
			iv := m.Inventorier
			w, err := c.inventoryMachine(ctx, m.Name, &iv, nil)
			for _, x := range w {
				warnings = append(warnings, m.Name+" : "+x)
			}
			if err != nil {
				warnings = append(warnings, m.Name+" : "+err.Error())
			}
		}
	}
	return warnings, nil
}

func toStoreResources(rs []coolify.Resource) []store.CoolifyResource {
	out := make([]store.CoolifyResource, len(rs))
	for i, r := range rs {
		out[i] = store.CoolifyResource{
			ID: r.ID, UUID: r.UUID, Name: r.Name, Kind: r.Kind, Project: r.Project, FQDN: r.FQDN,
			Status: r.Status, GitRepository: r.GitRepository, GitBranch: r.GitBranch, Git: r.GitCommit, Link: r.Link,
		}
	}
	return out
}

// PartialError signale des fiches OSV qui n'ont pas pu être récupérées : le reste de
// l'analyse est valable et se poursuit (KEV, EPSS…), ces failles seront retentées au
// prochain passage.
type PartialError struct {
	Failed int
	First  error
}

func (e *PartialError) Error() string {
	return fmt.Sprintf("%d fiches OSV non récupérées (retentées au prochain passage), dont: %v", e.Failed, e.First)
}

func (e *PartialError) Unwrap() error { return e.First }

// DefaultWorkers est le nombre de téléchargements de fiches menés en parallèle.
const DefaultWorkers = 16

// Match interroge OSV pour tous les paquets connus et met à jour les failles.
//
// Les fiches nouvelles ou modifiées sont téléchargées en parallèle et enregistrées une
// à une : une analyse interrompue reprend où elle s'était arrêtée. Une fiche qui échoue
// n'arrête pas les autres ; elle est signalée par une PartialError.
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

	// Failles distinctes, et lesquelles sont à télécharger : une seule requête SQL pour
	// savoir ce que la base connaît déjà.
	wanted := map[string]time.Time{}
	for _, refs := range results {
		for _, r := range refs {
			if m, ok := wanted[r.ID]; !ok || r.Modified.After(m) {
				wanted[r.ID] = r.Modified
			}
		}
	}
	known, err := c.Store.VulnsModified(ctx)
	if err != nil {
		return err
	}
	var stale []string
	for id, m := range wanted {
		// La base garde les dates à la seconde, OSV les donne avec des fractions : sans
		// arrondi, chaque fiche paraîtrait modifiée et serait retéléchargée à chaque passage.
		if km, ok := known[id]; !ok || m.Truncate(time.Second).After(km) {
			stale = append(stale, id)
		}
	}
	slices.Sort(stale)

	// Une fiche n'est gardée que le temps d'en tirer ce que le rattachement utilise : la
	// version corrigée pour chaque paquet concerné, et si elle est retirée. Garder les
	// fiches décodées (certaines pèsent plusieurs Mo, celles du noyau Linux par exemple)
	// faisait grossir la mémoire de toutes les fiches de la base, jusqu'à l'OOM.
	byVuln := map[string][]int{}
	for i, refs := range results {
		for _, r := range refs {
			byVuln[r.ID] = append(byVuln[r.ID], i)
		}
	}
	type pairKey struct {
		pkg int
		id  string
	}
	fixedOf := map[pairKey]string{}
	withdrawn := map[string]bool{}
	digested := map[string]bool{}
	failed := map[string]error{}
	var mu sync.Mutex
	digest := func(id string, v *osvschema.Vulnerability) {
		w := v.GetWithdrawn() != nil
		fx := make([]string, len(byVuln[id]))
		if !w {
			for k, i := range byVuln[id] {
				fx[k] = osv.FixedVersion(v, query[i])
			}
		}
		mu.Lock()
		defer mu.Unlock()
		digested[id] = true
		withdrawn[id] = w
		for k, i := range byVuln[id] {
			fixedOf[pairKey{i, id}] = fx[k]
		}
	}

	var done atomic.Int64
	progress(ctx, PhaseVulns, "", 0, len(stale))
	workers := c.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	jobs := make(chan string)
	var wg sync.WaitGroup
	for range min(workers, max(len(stale), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				v, err := c.download(ctx, id)
				if err != nil {
					mu.Lock()
					failed[id] = err
					mu.Unlock()
				} else {
					digest(id, v)
				}
				progress(ctx, PhaseVulns, "", int(done.Add(1)), len(stale))
			}
		}()
	}
feed:
	for _, id := range stale {
		select {
		case jobs <- id:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}

	// Fiches déjà à jour en base : relues une à une.
	loadErr := map[string]error{}
	for id := range byVuln {
		if digested[id] || failed[id] != nil {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sv, err := c.Store.GetVuln(ctx, id)
		var v *osvschema.Vulnerability
		if err == nil {
			v, err = osv.ParseVuln([]byte(sv.Raw))
		}
		if err != nil {
			loadErr[id] = fmt.Errorf("%s: %w", id, err)
			continue
		}
		digest(id, v)
	}

	// Rattachement aux paquets. Un paquet dont une fiche manque garde ses anciennes
	// failles plutôt que d'en perdre.
	var firstErr error
	skipped := map[string]bool{}
	for i, refs := range results {
		progress(ctx, PhaseLink, "", i, len(results))
		var pvs []store.PkgVuln
		complete := true
		for _, r := range refs {
			err := failed[r.ID]
			if err == nil {
				err = loadErr[r.ID]
			}
			if err != nil {
				complete = false
				skipped[r.ID] = true
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if withdrawn[r.ID] {
				continue
			}
			pvs = append(pvs, store.PkgVuln{VulnID: r.ID, Fixed: fixedOf[pairKey{i, r.ID}]})
		}
		if !complete {
			continue
		}
		if err := c.Store.SetPackageVulns(ctx, keys[i], pvs); err != nil {
			return err
		}
	}
	if len(skipped) > 0 {
		return &PartialError{Failed: len(skipped), First: firstErr}
	}
	return nil
}

// download récupère une fiche chez OSV et l'enregistre.
func (c *Collector) download(ctx context.Context, id string) (*osvschema.Vulnerability, error) {
	v, raw, err := c.OSV.GetVuln(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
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
		sv.ID = id
	}
	if v.GetPublished() == nil {
		sv.Published = time.Time{}
	}
	if err := c.Store.UpsertVuln(ctx, sv); err != nil {
		return nil, err
	}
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
	go c.watchUpdateRequests(ctx, 3*time.Second)
	t := time.NewTicker(tick)
	defer t.Stop()
	baseScan, baseMatch := scanEvery, matchEvery
	for {
		if c.Reload != nil {
			if err := c.Reload(ctx); err != nil {
				slog.Warn("réglages", "erreur", err)
			}
		}
		scanEvery, matchEvery = baseScan, baseMatch
		if c.ScanEvery > 0 {
			scanEvery = c.ScanEvery
		}
		if c.MatchEvery > 0 {
			matchEvery = c.MatchEvery
		}
		c.updateTick(ctx, &lastCheck)
		c.testAlertTick(ctx)
		c.startIntrusion(ctx)
		if c.Notifier != nil {
			if err := c.Notifier.Machines(ctx, time.Now()); err != nil {
				slog.Warn("alerte machine silencieuse", "erreur", err)
			}
		}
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

// stateError : état « en échec » d'une demande ou d'un tour (méta, analyse, PR)
const stateError = "error"
