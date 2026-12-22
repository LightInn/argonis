// Package collector inventorie l'hôte et ses conteneurs, les relie à Coolify
// et croise les paquets avec OSV. Il tourne en root et n'ouvre aucun port.
package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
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
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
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
	EOL      EOLAPI        // nil : pas de fins de support des services de l'hôte
	Distro   DistroAPI     // nil : pas de suivi de sécurité de Debian
	CPE      CPEAPI        // nil : pas de failles par CPE pour les serveurs hors distribution
	Ubuntu   UbuntuAPI     // nil : pas de suivi de sécurité d'Ubuntu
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
	// VersionCheck : lire la dernière version publiée même sans pouvoir l'installer
	// (UpdateStart nil), une fois par jour, pour le geste « Argonis en retard ».
	VersionCheck bool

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
	scanning          atomic.Bool                            // une analyse (pass) est en cours
	intrusionRetryAt  atomic.Int64                           // passage à refaire à cette heure (UnixNano, 0 : aucun), après ErrSlow
	intrusionRetries  atomic.Int32                           // nouveaux essais faits d'affilée
	intrusionRedone   bool                                   // le passage d'après une mise à jour d'Argonis est lancé (une fois par démarrage)
	eolRetry          time.Time                              // fins de support : pas de nouvel essai avant (après un échec)
	distroRetry       time.Time                              // suivi de Debian : idem
	ubuntuRetry       time.Time                              // suivi d'Ubuntu : idem

	// Report : le rapport de la semaine (voir report.go).
	Report      ReportConfig
	reportTried time.Time // dernière tentative d'envoi à son heure

	// Mise à jour (facultatif) : vérification de la dernière version, et lancement
	// de `argonis update` hors du service quand le dashboard le demande.
	UpdateCheck func(ctx context.Context) (string, error)
	UpdateStart func(ctx context.Context) error
	// DistroCheck lit les versions publiées de k3s ou de RKE2 (update.FetchChannels), une fois par
	// jour comme la dernière version d'Argonis et coupée par le même réglage (VersionCheck) : le
	// geste d'un cluster n'est proposé que si sa branche a plus récent. nil : aucune lecture.
	DistroCheck   func(ctx context.Context, distro string) (update.Channels, error)
	distroChecked time.Time // dernière lecture des canaux
	distroCleared bool      // lecture coupée : canaux déjà effacés
	// UpdatedBy : qui met Argonis à jour quand UpdateStart est nil (store.UpdatedByKubernetes,
	// store.UpdatedByOther), dit par le geste « Argonis en retard ».
	UpdatedBy string
	// UpgradeCommand : la commande qui installe une nouvelle version là où tourne Argonis
	// (where.Place.Upgrade), quand UpdateStart est nil.
	UpgradeCommand string
	// RestartStart redémarre les services de cette machine (nil : demande ignorée).
	RestartStart func(ctx context.Context) error
	// Release rend au système la mémoire libérée par une analyse (nil : le runtime la garde
	// jusqu'à sa limite). Un inventaire d'images alloue des centaines de Mo, jetés à la fin.
	Release func()
	// NoResume : une analyse coupée n'est pas redemandée (argonis scan : Ctrl-C veut dire
	// « arrête », pas « recommence derrière moi »).
	NoResume bool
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
		// Sans clé, le NIST limite le débit (HTTP 429) à chaque tour : c'est attendu, pas un
		// échec de l'analyse ; l'état de la source le dit (Veille › Sources), pas l'Aperçu.
		// Une clé refusée ou le NIST injoignable restent un avertissement.
		if !errors.Is(failed, intel.ErrRateLimited) {
			return []string{"NVD : " + failed.Error()}
		}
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
		if err := c.refreshEPSS(ctx); err != nil {
			_ = c.Store.FeedError(ctx, "epss", err.Error())
			warnings = append(warnings, "scores EPSS : "+err.Error())
		}
	}
	return warnings
}

// refreshEPSS demande les scores des CVE dont le score est absent ou trop ancien.
func (c *Collector) refreshEPSS(ctx context.Context) error {
	cves, err := c.Store.CVEsForEPSS(ctx, EPSSMaxAge)
	if err != nil || len(cves) == 0 {
		return err
	}
	scores, err := c.Intel.Scores(ctx, cves)
	if err != nil {
		return err
	}
	return c.Store.SaveEPSS(ctx, cves, scores)
}

// Kinds d'exécution.
const (
	KindFull  = "full"
	KindMatch = "match"
	// KindTarget : revérification d'un geste, quelques cibles relues puis le rapprochement.
	KindTarget = "target"
)

// Run exécute une analyse et l'inscrit dans l'historique.
func (c *Collector) Run(ctx context.Context, kind string) error {
	var inventory func(context.Context) ([]string, error)
	if kind == KindFull {
		inventory = c.Inventory
	}
	return c.run(ctx, kind, inventory)
}

// RunTargets relit les seules cibles ids (revérification d'un geste, demandée au dashboard),
// sans toucher aux autres, puis rapproche et classe comme toute analyse.
func (c *Collector) RunTargets(ctx context.Context, ids []string) error {
	return c.run(ctx, KindTarget, func(ctx context.Context) ([]string, error) { return c.InventoryTargets(ctx, ids) })
}

// run exécute une analyse : l'inventaire (nil : aucun), puis le rapprochement et la suite.
func (c *Collector) run(ctx context.Context, kind string, inventory func(context.Context) ([]string, error)) error {
	start := time.Now()
	id, err := c.Store.StartScan(ctx, kind)
	if err != nil {
		return err
	}
	clock := newPhaseClock()
	ctx = WithProgress(ctx, throttled(clock.wrap(func(phase, detail string, done, total int) {
		if err := c.Store.SetScanProgress(context.WithoutCancel(ctx), id, phase, detail, done, total); err != nil {
			slog.Debug("progression", "erreur", err)
		}
	})))
	var warnings []string
	if inventory != nil {
		warnings, err = inventory(ctx)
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
		var w []string
		pctx, w = c.afterMatch(ctx)
		warnings = append(warnings, w...)
	}
	// Après un rapprochement partiel, une faille absente peut n'être qu'une faille pas vue :
	// l'historique attend l'analyse suivante pour ne pas inscrire de fausses corrections.
	if err == nil && complete {
		if herr := c.Store.RecordHistory(pctx); herr != nil {
			warnings = append(warnings, "historique : "+herr.Error())
		}
	}
	status, msg, err := c.closeScan(ctx, id, err, warnings)
	slog.Info("analyse terminée", "type", kind, "statut", status, "durée", time.Since(start).Round(time.Second), "cpu", clock.summary(), "message", msg)
	c.finishRechecks(ctx, start, recheckEnd(err, complete))
	return err
}

// closeScan inscrit la fin de l'analyse id : réussie (avec ses avertissements), en échec, ou
// interrompue par l'arrêt du collecteur. Elle rend le statut, le message et l'erreur à rendre.
func (c *Collector) closeScan(ctx context.Context, id int64, err error, warnings []string) (status, msg string, _ error) {
	// Contexte indépendant : l'historique doit être clos même à l'arrêt du service.
	bg := context.WithoutCancel(ctx)
	if ctx.Err() != nil {
		// Arrêtée en route : ni réussie ni en échec, et les sources coupées ne sont pas en
		// faute. Ses avertissements ne sont que des « context canceled » : l'analyse est dite
		// interrompue, et redemandée pour reprendre au redémarrage (sauf NoResume).
		if ierr := c.Store.InterruptScan(bg, id, !c.NoResume); ierr != nil {
			slog.Warn("analyse interrompue", "erreur", ierr)
		}
		msg = store.ScanResumesMessage
		if c.NoResume {
			msg = store.ScanStoppedMessage
		}
		return store.ScanInterrupted, msg, ctx.Err()
	}
	status, msg = "ok", strings.Join(warnings, " ; ")
	if err != nil {
		status, msg = stateError, strings.Join(append([]string{err.Error()}, warnings...), " ; ")
	}
	if ferr := c.Store.FinishScan(bg, id, status, msg); ferr != nil && err == nil {
		err = ferr
	}
	return status, msg, err
}

// recheckEnd : comment l'analyse s'est finie, pour les revérifications qu'elle close.
func recheckEnd(err error, complete bool) store.RecheckEnd {
	end := store.RecheckEnd{Err: err}
	if !complete {
		end.Incomplete = "des fiches de failles n'ont pas été récupérées"
	}
	return end
}

// finishRechecks close les revérifications de gestes que cette analyse a relues.
func (c *Collector) finishRechecks(ctx context.Context, start time.Time, end store.RecheckEnd) {
	if errors.Is(end.Err, context.Canceled) {
		end.Err = errors.New("analyse interrompue par l'arrêt du collecteur")
	}
	if ferr := c.Store.FinishRechecks(context.WithoutCancel(ctx), start, end); ferr != nil {
		slog.Warn("revérifications", "erreur", ferr)
	}
}

// afterMatch rafraîchit les sources de priorité (KEV, EPSS, NVD, veille), puis envoie les
// alertes et note les correctifs. Il rend le contexte qui porte l'instantané des constats :
// les données sont à jour, alertes, correctifs et historique lisent tous les constats, un
// seul instantané les sert (il se recalcule seul si une écriture le change).
func (c *Collector) afterMatch(ctx context.Context) (context.Context, []string) {
	progress(ctx, PhaseIntel, "", 0, 0)
	warnings := c.refreshIntel(ctx, c.KEV, c.EPSS)
	warnings = append(warnings, c.refreshNVD(ctx)...)
	warnings = append(warnings, c.refreshFeeds(ctx)...)
	pctx := c.Store.PinSnapshot(ctx)
	if c.Notifier != nil {
		if err := c.Notifier.Run(pctx); err != nil {
			warnings = append(warnings, err.Error())
		}
		if err := c.Notifier.Announcements(ctx); err != nil {
			warnings = append(warnings, err.Error())
		}
	}
	if err := notify.WatchPatches(pctx, c.Store, c.Notifier, c.PatchAlerts, time.Now()); err != nil {
		warnings = append(warnings, "correctifs : "+err.Error())
	}
	// Fins de support : seulement le plan d'action en dépend, jamais les alertes. Lues après
	// elles, une source lente ne retarde aucune alerte.
	warnings = append(warnings, c.refreshEOL(ctx)...)
	// Suivi de Debian : lu après les alertes, lui aussi (17 Mo à télécharger). Ses décisions
	// rangent les failles à partir du tour suivant.
	warnings = append(warnings, c.refreshDistro(ctx)...)
	warnings = append(warnings, c.refreshCPE(ctx)...)
	warnings = append(warnings, c.refreshUbuntu(ctx)...)
	return pctx, warnings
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
	var off []report.Source // sources présentes que la configuration coupe
	if c.Engines != nil {
		off = c.Engines(ctx).Off
	}
	cool := offOf(off, report.SourceCoolify) // Coolify sur la machine, sans connecteur
	if c.Coolify != nil {
		cool = []report.Source{{Kind: report.SourceCoolify}}
	}
	warnings, err := c.refreshCoolify(ctx, cool)
	c.saveSources(ctx, []string{report.SourceCoolify}, cool, true)
	if err != nil {
		return warnings, err
	}
	warnings, err = c.inventoryMachine(ctx, c.NodeName(), &c.Inventorier, warnings)
	if err != nil {
		return warnings, err
	}
	w, err := c.inventorySources(ctx, offOf(off, report.SourceIncus))
	return append(warnings, w...), err
}

// refreshCoolify relit les ressources de Coolify ; Coolify injoignable n'est qu'un avertissement.
// src (un élément, ou nil) reçoit le relevé de la source.
func (c *Collector) refreshCoolify(ctx context.Context, src []report.Source) ([]string, error) {
	if c.Coolify == nil {
		return nil, nil
	}
	progress(ctx, PhaseCoolify, "", 0, 0)
	resources, err := c.Coolify.Resources(ctx)
	if err != nil {
		w := fmt.Sprintf("Coolify: %v", err)
		slog.Warn(w)
		if len(src) > 0 {
			src[0].Error = err.Error()
		}
		return []string{w}, nil
	}
	if len(src) > 0 {
		src[0].Items = len(resources)
	}
	return nil, c.Store.SaveCoolifyResources(ctx, toStoreResources(resources))
}

// inventorySources inventorie les machines de toutes les sources (instances Incus,
// conteneurs Proxmox…) et oublie celles qu'aucune ne liste plus. Une source illisible
// suspend l'oubli pour ce tour : ses machines ne disparaissent pas sur une panne. L'échec
// d'une machine n'arrête pas les autres.
//
// Chaque source est relevée (report.Source) : son nombre de machines, et celles dont les
// paquets n'ont pas pu être lus (VM sans agent), ou pourquoi elle n'a rien listé.
//
// off : les sources de machines présentes que la configuration coupe, relevées avec les autres.
func (c *Collector) inventorySources(ctx context.Context, off []report.Source) ([]string, error) {
	var warnings []string
	var all []Machine
	var from []int // source de chaque machine de all
	srcs := make([]report.Source, len(c.Sources))
	complete := true
	base := c.Inventorier
	base.Engines = nil // les moteurs relus sont ceux de la machine, pas de ses instances
	for i, src := range c.Sources {
		machines, w, err := src.Machines(ctx, c.NodeName(), base)
		warnings = append(warnings, w...)
		srcs[i] = report.Source{Kind: machineSourceKind(src), Items: len(machines)}
		if err != nil {
			warnings = append(warnings, err.Error())
			srcs[i].Error = err.Error()
			complete = false
			continue
		}
		all = append(all, machines...)
		from = append(from, slices.Repeat([]int{i}, len(machines))...)
	}
	c.saveSources(ctx, MachineSourceKinds, append(slices.Clip(srcs), off...), false)
	if complete && len(c.Sources) > 0 {
		if err := c.forgetUnlisted(ctx, all); err != nil {
			return warnings, err
		}
	}
	w, err := c.inventoryAll(ctx, all, from, srcs)
	warnings = append(warnings, w...)
	if err != nil {
		return warnings, err
	}
	c.saveSources(ctx, MachineSourceKinds, append(slices.Clip(srcs), off...), true)
	return warnings, nil
}

// inventoryAll inventorie les machines des sources ; srcs[from[i]] compte celles dont les
// paquets n'ont pas pu être lus.
func (c *Collector) inventoryAll(ctx context.Context, all []Machine, from []int, srcs []report.Source) ([]string, error) {
	var warnings []string
	for i, m := range all {
		if ctx.Err() != nil {
			return warnings, ctx.Err()
		}
		iv := m.Inventorier
		unread := watchHostScan(&iv)
		w, err := c.inventoryMachine(ctx, m.Name, &iv, nil)
		for _, x := range w {
			warnings = append(warnings, m.Name+" : "+x)
		}
		if err != nil {
			warnings = append(warnings, m.Name+" : "+err.Error())
		}
		if *unread {
			srcs[from[i]].Unread++
		}
	}
	return warnings, nil
}

// forgetUnlisted retire les machines de cette machine qui ne sont plus listées.
func (c *Collector) forgetUnlisted(ctx context.Context, machines []Machine) error {
	listed := map[string]bool{}
	for _, m := range machines {
		listed[m.Name] = true
	}
	gone, err := c.Store.ForgetMachines(ctx, c.NodeName()+".", listed)
	for _, n := range gone {
		slog.Info("machine retirée (instance arrêtée ou supprimée)", "machine", n)
	}
	return err
}

func toStoreResources(rs []coolify.Resource) []store.CoolifyResource {
	out := make([]store.CoolifyResource, len(rs))
	for i, r := range rs {
		out[i] = store.CoolifyResource{
			ID: r.ID, UUID: r.UUID, Name: r.Name, Kind: r.Kind, Project: r.Project, FQDN: r.FQDN,
			Status: r.Status, GitRepository: r.GitRepository, GitBranch: r.GitBranch, Git: r.GitCommit, Link: r.Link, BuildPack: r.BuildPack,
		}
		if b := r.Backup; b != nil {
			out[i].Backup = &store.CoolifyBackup{Scheduled: b.Scheduled, Runs: b.Runs, LastSuccess: b.LastSuccess, NoRuns: b.NoRuns}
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
	started := time.Now().UTC().Format(time.RFC3339)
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
	m := newMatchRun(c, keys, query, results)
	stale, err := m.staleVulns(ctx)
	if err != nil {
		return err
	}
	if err := m.downloadAll(ctx, stale); err != nil {
		return err
	}
	all, err := m.rereadAll(ctx)
	if err != nil {
		return err
	}
	// Relire les fiches en base fait partie du rattachement : « vulns » ne dit plus que les
	// téléchargements.
	progress(ctx, PhaseLink, "", 0, len(m.results))
	if err := m.loadKnown(ctx, all); err != nil {
		return err
	}
	if err := m.refetchUnreadable(ctx); err != nil {
		return err
	}
	err = m.link(ctx)
	slog.Info("rapprochement", "paquets", len(keys), "fiches", len(m.byVuln), "téléchargées", len(stale), "relues en base", m.reread, "illisibles retéléchargées", m.refetched, "toutes relues", all)
	var partial *PartialError
	if err != nil && !errors.As(err, &partial) {
		return err
	}
	if all {
		// Les liens écrits viennent tous de cette version : les tours suivants s'y fient. Même
		// si une fiche manque : son téléchargement a échoué ; absente de la base, elle sera
		// téléchargée, relue et son lien recalculé à son retour. (Une fiche illisible en base
		// est retéléchargée, refetchUnreadable ; si cela échoue aussi, elle garde son ancien
		// lien jusqu'à la prochaine version d'Argonis, qui relit tout.) Sans cela, une seule fiche introuvable
		// faisait relire toutes les fiches de la base à chaque tour.
		if serr := c.Store.SetMeta(ctx, store.MetaMatchVersion, c.Version); serr != nil {
			return serr
		}
	}
	if err == nil {
		// Un inventaire changé depuis n'est pas rapproché : l'historique attend la prochaine fois.
		return c.Store.SetMeta(ctx, store.MetaMatchedAt, started)
	}
	return err
}

// matchRun est un rapprochement en cours : les réponses d'OSV pour chaque paquet, et ce
// qu'on a tiré de chaque fiche.
//
// Une fiche n'est gardée que le temps d'en tirer ce que le rattachement utilise : la
// version corrigée pour chaque paquet concerné, et si elle est retirée. Garder les
// fiches décodées (certaines pèsent plusieurs Mo, celles du noyau Linux par exemple)
// faisait grossir la mémoire de toutes les fiches de la base, jusqu'à l'OOM.
type matchRun struct {
	c       *Collector
	keys    []store.PkgKey
	query   []osv.Package
	results [][]osv.Ref
	byVuln  map[string][]int // fiche → paquets (index) qu'elle touche

	mu        sync.Mutex
	fixedOf   map[pairKey]string
	withdrawn map[string]bool
	digested  map[string]bool
	failed    map[string]error                   // téléchargement en échec
	loadErr   map[string]error                   // fiche en base illisible
	reread    int                                // fiches relues en base (loadKnown)
	refetched int                                // fiches illisibles en base, retéléchargées
	before    map[store.PkgKey]map[string]string // liens en base, lus si une fiche manque (link)
}

// pairKey désigne une faille sur un paquet (par son index).
type pairKey struct {
	pkg int
	id  string
}

func newMatchRun(c *Collector, keys []store.PkgKey, query []osv.Package, results [][]osv.Ref) *matchRun {
	m := &matchRun{
		c: c, keys: keys, query: query, results: results, byVuln: map[string][]int{},
		fixedOf: map[pairKey]string{}, withdrawn: map[string]bool{}, digested: map[string]bool{},
		failed: map[string]error{}, loadErr: map[string]error{},
	}
	for i, refs := range results {
		for _, r := range refs {
			m.byVuln[r.ID] = append(m.byVuln[r.ID], i)
		}
	}
	return m
}

// staleVulns : les failles à télécharger, nouvelles ou modifiées. Une seule requête SQL
// pour savoir ce que la base connaît déjà.
func (m *matchRun) staleVulns(ctx context.Context) ([]string, error) {
	wanted := map[string]time.Time{}
	for _, refs := range m.results {
		for _, r := range refs {
			if t, ok := wanted[r.ID]; !ok || r.Modified.After(t) {
				wanted[r.ID] = r.Modified
			}
		}
	}
	known, err := m.c.Store.VulnsModified(ctx)
	if err != nil {
		return nil, err
	}
	var stale []string
	for id, t := range wanted {
		// La base garde les dates à la seconde, OSV les donne avec des fractions : sans
		// arrondi, chaque fiche paraîtrait modifiée et serait retéléchargée à chaque passage.
		if kt, ok := known[id]; !ok || t.Truncate(time.Second).After(kt) {
			stale = append(stale, id)
		}
	}
	slices.Sort(stale)
	return stale, nil
}

// digest tire d'une fiche la version corrigée pour chaque paquet touché, et si elle est retirée.
func (m *matchRun) digest(id string, v *osvschema.Vulnerability) {
	w := v.GetWithdrawn() != nil
	fx := make([]string, len(m.byVuln[id]))
	if !w {
		for k, i := range m.byVuln[id] {
			fx[k] = osv.FixedVersion(v, m.query[i])
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.digested[id] = true
	m.withdrawn[id] = w
	for k, i := range m.byVuln[id] {
		m.fixedOf[pairKey{i, id}] = fx[k]
	}
}

// downloadAll télécharge les fiches en parallèle ; un seul écrivain les enregistre, par lots
// (une transaction par fiche, des milliers à la suite, affamait l'autre processus). Une analyse
// interrompue reprend où elle s'était arrêtée : chaque lot enregistré est acquis.
func (m *matchRun) downloadAll(ctx context.Context, stale []string) error {
	var done atomic.Int64
	progress(ctx, PhaseVulns, "", 0, len(stale))
	workers := m.c.Workers
	if workers <= 0 {
		workers = DefaultWorkers
	}
	jobs := make(chan string)
	fetched := make(chan fetchedVuln, 2*workers)
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		m.saveAll(ctx, fetched)
	}()
	var wg sync.WaitGroup
	for range min(workers, max(len(stale), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if v, sv, err := m.c.fetch(ctx, id); err != nil {
					m.fail(id, err)
				} else {
					fetched <- fetchedVuln{id, v, sv}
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
	close(fetched)
	<-saved
	return ctx.Err()
}

// fetchedVuln : une fiche téléchargée, pas encore enregistrée.
type fetchedVuln struct {
	id string
	v  *osvschema.Vulnerability
	sv store.Vuln
}

// maxSaveBatch borne un enregistrement de fiches (la mémoire des fiches décodées en attente).
const maxSaveBatch = 500

// saveAll enregistre les fiches à mesure qu'elles arrivent : tout ce qui attend part ensemble.
// Une fiche n'est exploitée (digest) qu'une fois enregistrée ; celles qu'on n'a pas pu
// enregistrer sont retentées au prochain passage.
func (m *matchRun) saveAll(ctx context.Context, in <-chan fetchedVuln) {
	for first := range in {
		batch := drain(in, []fetchedVuln{first})
		vs := make([]store.Vuln, len(batch))
		for i, f := range batch {
			vs[i] = f.sv
		}
		err := m.c.Store.UpsertVulns(ctx, vs)
		for _, f := range batch {
			if err != nil {
				m.fail(f.id, fmt.Errorf("%s: %w", f.id, err))
			} else {
				m.digest(f.id, f.v)
			}
		}
	}
}

// drain ajoute au lot les fiches déjà arrivées, sans attendre les suivantes.
func drain(in <-chan fetchedVuln, batch []fetchedVuln) []fetchedVuln {
	for len(batch) < maxSaveBatch {
		select {
		case f, ok := <-in:
			if !ok {
				return batch
			}
			batch = append(batch, f)
		default:
			return batch
		}
	}
	return batch
}

func (m *matchRun) fail(id string, err error) {
	m.mu.Lock()
	m.failed[id] = err
	m.mu.Unlock()
}

// loadKnown complète ce que le rattachement doit savoir des fiches déjà à jour en base, sans
// téléchargement. Une fiche inchangée dont chaque paquet touché a déjà son lien en base n'est
// pas relue : la version corrigée écrite vaut toujours (même fiche, même version du paquet),
// et une fiche retirée n'a pas de lien. Seules les autres (un paquet nouveau ou d'une autre
// version, une fiche retirée, ou toutes si all) sont relues et analysées : relire et décoder
// chaque fiche à chaque tour était l'essentiel du CPU d'un rapprochement où rien ne change.
func (m *matchRun) loadKnown(ctx context.Context, all bool) error {
	reread, err := m.toReread(ctx, all)
	if err != nil {
		return err
	}
	m.reread = len(reread)
	err = m.c.Store.EachVulnRaw(ctx, reread, func(id, raw string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		v, err := osv.ParseVuln([]byte(raw))
		if err != nil {
			m.loadErr[id] = fmt.Errorf("%s: %w", id, err)
			return nil
		}
		m.digest(id, v)
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range reread {
		if !m.digested[id] && m.loadErr[id] == nil {
			m.loadErr[id] = fmt.Errorf("%s: %w", id, errVulnGone)
		}
	}
	return nil
}

// refetchUnreadable retélécharge les fiches que loadKnown n'a pas pu relire (illisibles, ou
// purgées entre-temps). Leur date chez OSV n'ayant pas bougé, staleVulns ne les redemanderait
// jamais : le paquet garderait pour toujours son ancien lien. Un échec reste compté (failed).
func (m *matchRun) refetchUnreadable(ctx context.Context) error {
	if len(m.loadErr) == 0 {
		return nil
	}
	ids := slices.Sorted(maps.Keys(m.loadErr))
	clear(m.loadErr)
	if err := m.downloadAll(ctx, ids); err != nil {
		return err
	}
	m.refetched = len(ids)
	progress(ctx, PhaseLink, "", 0, len(m.results))
	return nil
}

// errVulnGone : une fiche connue au début du rapprochement n'est plus en base (purgée entre-temps).
var errVulnGone = errors.New("fiche absente de la base")

// toReread : les fiches à relire en base, les autres reprenant leurs liens (fromLinks).
func (m *matchRun) toReread(ctx context.Context, all bool) ([]string, error) {
	var links map[store.PkgKey]map[string]string
	if !all {
		var err error
		if links, err = m.c.Store.KnownLinks(ctx); err != nil {
			return nil, err
		}
	}
	var reread []string
	for id, pkgs := range m.byVuln {
		if m.digested[id] || m.failed[id] != nil || (!all && m.fromLinks(id, pkgs, links)) {
			continue
		}
		reread = append(reread, id)
	}
	slices.Sort(reread)
	return reread, nil
}

// rereadAll : faut-il relire toutes les fiches déjà en base, même celles dont les liens sont
// écrits ? Oui au premier rapprochement d'une version d'Argonis (sa lecture des versions
// corrigées a pu changer), et sans version connue.
func (m *matchRun) rereadAll(ctx context.Context) (bool, error) {
	if m.c.Version == "" {
		return true, nil
	}
	v, err := m.c.Store.Meta(ctx, store.MetaMatchVersion)
	return v != m.c.Version, err
}

// fromLinks reprend des liens en base la version corrigée de la fiche id pour chacun de ses
// paquets ; faux (rien n'est repris) si l'un d'eux n'a pas encore ce lien.
func (m *matchRun) fromLinks(id string, pkgs []int, links map[store.PkgKey]map[string]string) bool {
	for _, i := range pkgs {
		if _, ok := links[m.keys[i]][id]; !ok {
			return false
		}
	}
	for _, i := range pkgs {
		m.fixedOf[pairKey{i, id}] = links[m.keys[i]][id]
	}
	return true
}

// link rattache les failles aux paquets. Les liens sont calculés d'abord, puis écrits d'une
// traite : seul ce qui a changé l'est. Une fiche qui manque (téléchargement ou lecture en
// échec) garde le lien qu'elle avait, plutôt que de le perdre, et compte dans la PartialError ;
// les autres failles du paquet sont rattachées quand même. Ne pas rattacher tout le paquet
// laissait ses fiches téléchargées sans lien : le nettoyage de l'inventaire suivant
// (PruneSources) les supprimait, et chaque tour les retéléchargeait toutes.
func (m *matchRun) link(ctx context.Context) error {
	var firstErr error
	skipped := map[string]bool{}
	sets := make([]store.PackageVulns, 0, len(m.results))
	for i, refs := range m.results {
		pvs, missing := m.pkgVulns(i, refs)
		pvs, err := m.keepMissing(ctx, i, pvs, missing)
		if err != nil {
			return err
		}
		for _, id := range missing {
			skipped[id] = true
			if firstErr == nil {
				firstErr = m.errOf(id)
			}
		}
		sets = append(sets, store.PackageVulns{Key: m.keys[i], Vulns: pvs})
	}
	if err := m.c.Store.LinkVulns(ctx, sets); err != nil {
		return err
	}
	if len(skipped) > 0 {
		return &PartialError{Failed: len(skipped), First: firstErr}
	}
	return nil
}

// keepMissing ajoute aux liens pvs du paquet i ceux qu'il avait déjà vers ses fiches
// manquantes. Les liens en base ne sont lus qu'au premier paquet à qui il en manque.
func (m *matchRun) keepMissing(ctx context.Context, i int, pvs []store.PkgVuln, missing []string) ([]store.PkgVuln, error) {
	if len(missing) == 0 {
		return pvs, nil
	}
	if m.before == nil {
		var err error
		if m.before, err = m.c.Store.KnownLinks(ctx); err != nil {
			return nil, err
		}
	}
	for _, id := range missing {
		if fixed, ok := m.before[m.keys[i]][id]; ok {
			pvs = append(pvs, store.PkgVuln{VulnID: id, Fixed: fixed})
		}
	}
	return pvs, nil
}

// pkgVulns : les failles d'un paquet (fiches retirées exclues), et celles dont la fiche manque.
func (m *matchRun) pkgVulns(i int, refs []osv.Ref) (pvs []store.PkgVuln, missing []string) {
	for _, r := range refs {
		switch {
		case m.errOf(r.ID) != nil:
			missing = append(missing, r.ID)
		case !m.withdrawn[r.ID]:
			pvs = append(pvs, store.PkgVuln{VulnID: r.ID, Fixed: m.fixedOf[pairKey{i, r.ID}]})
		}
	}
	return pvs, missing
}

// errOf : pourquoi la fiche manque (téléchargement ou lecture), nil si elle est là.
func (m *matchRun) errOf(id string) error {
	if err := m.failed[id]; err != nil {
		return err
	}
	return m.loadErr[id]
}

// fetch récupère une fiche chez OSV, prête à enregistrer.
func (c *Collector) fetch(ctx context.Context, id string) (*osvschema.Vulnerability, store.Vuln, error) {
	v, raw, err := c.OSV.GetVuln(ctx, id)
	if err != nil {
		return nil, store.Vuln{}, fmt.Errorf("%s: %w", id, err)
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
	return v, sv, nil
}

// Loop exécute les analyses à intervalle régulier et à la demande du dashboard.
// Une analyse en échec n'est retentée qu'au bout de retryDelay.
func (c *Collector) Loop(ctx context.Context, scanEvery, matchEvery time.Duration) error {
	const tick = 10 * time.Second
	const retryDelay = 10 * time.Minute
	killed, err := c.restart(ctx)
	if err != nil {
		return err
	}
	var lastFail, lastCheck time.Time
	// Coupé net plusieurs fois de suite pendant une analyse (mémoire épuisée…) : l'analyse
	// planifiée attend un intervalle au lieu de repartir à chaque redémarrage.
	scanFirst, _ := c.intervals(ctx, scanEvery, matchEvery)
	hold := resumeHold(killed, time.Now(), scanFirst)
	go c.watchUpdateRequests(ctx, 3*time.Second)
	go c.heartbeat(ctx, time.Minute)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		scan, match := c.intervals(ctx, scanEvery, matchEvery)
		c.chores(ctx, &lastCheck)
		kind, targets, requested := c.nextScan(ctx, scan, match)
		if kind != "" && (requested || scheduledReady(lastFail, hold, retryDelay)) {
			if err := c.pass(ctx, kind, targets); err != nil {
				if errors.Is(err, context.Canceled) {
					return nil
				}
				lastFail = time.Now()
			}
		}
		// Après l'analyse du tour, jamais avant : le passage refait après une mise à jour
		// partait au premier tour, en même temps que l'analyse complète, et journalctl, à la
		// priorité minimale, n'y recevait presque plus de CPU.
		c.startIntrusion(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// heartbeat publie un signe de vie (version, date) pour `argonis status`, aussi pendant une
// longue analyse : un tour de boucle peut durer plusieurs minutes. meta n'entre pas dans
// data_gen : le dashboard ne recalcule rien pour autant.
func (c *Collector) heartbeat(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := c.Store.SetMeta(ctx, store.MetaCollectorAlive, c.Version+"|"+time.Now().UTC().Format(time.RFC3339)); err != nil && ctx.Err() == nil {
			slog.Debug("signe de vie", "erreur", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// pass lance une analyse, puis rend au système la mémoire qu'elle a jetée.
func (c *Collector) pass(ctx context.Context, kind string, targets []string) error {
	c.scanning.Store(true)
	defer c.scanning.Store(false)
	var err error
	if kind == KindTarget {
		err = c.RunTargets(ctx, targets)
	} else {
		err = c.Run(ctx, kind)
	}
	if c.Release != nil {
		c.Release()
	}
	return err
}

// scheduledReady : une analyse planifiée (pas demandée) peut partir : le dernier échec date
// de plus de retry, et l'attente après des coupures répétées (resumeHold) est passée.
func scheduledReady(lastFail, hold time.Time, retry time.Duration) bool {
	return time.Since(lastFail) > retry && time.Now().After(hold)
}

// resumeHold : jusqu'à quand les analyses planifiées attendent après killed analyses coupées
// net de suite. La première est reprise aussitôt (redemandée) ; à partir de la deuxième,
// l'analyse planifiée attend every, pour ne pas boucler : une demande passe toujours.
func resumeHold(killed int, now time.Time, every time.Duration) time.Time {
	if killed < 2 {
		return time.Time{}
	}
	return now.Add(every)
}

// restart clôt ce qu'un arrêt a interrompu : analyses en cours, mise à jour en cours. Elle
// rend combien d'analyses ont été coupées net de suite (store.MarkInterrupted).
func (c *Collector) restart(ctx context.Context) (int, error) {
	killed, err := c.Store.MarkInterrupted(ctx)
	if err != nil {
		return 0, err
	}
	if killed > 1 {
		slog.Warn("analyse coupée net plusieurs fois de suite : pas de reprise immédiate", "fois", killed)
	}
	if st, _ := c.Store.Meta(ctx, store.MetaUpdateState); st == "running" {
		_ = c.Store.SetMeta(ctx, store.MetaUpdateState, "")
	}
	// Après une mise à jour qui change les règles de texte : le dashboard lit le classement
	// rangé avec chaque fiche au lieu de le recalculer à chaque démarrage.
	if n, err := c.Store.RefreshVulnTexts(ctx); err != nil {
		slog.Warn("classement des fiches", "erreur", err)
	} else if n > 0 {
		slog.Info("fiches reclassées", "fiches", n)
	}
	return killed, nil
}

// intervals relit les réglages et rend les fréquences d'analyse : celles des réglages,
// sinon celles du démarrage.
func (c *Collector) intervals(ctx context.Context, scanEvery, matchEvery time.Duration) (scan, match time.Duration) {
	if c.Reload != nil {
		if err := c.Reload(ctx); err != nil {
			slog.Warn("réglages", "erreur", err)
		}
	}
	scan, match = scanEvery, matchEvery
	if c.ScanEvery > 0 {
		scan = c.ScanEvery
	}
	if c.MatchEvery > 0 {
		match = c.MatchEvery
	}
	return scan, match
}

// chores : ce que chaque tour fait en plus des analyses (mise à jour, alerte de test,
// contrôle d'intrusion, machines silencieuses).
func (c *Collector) chores(ctx context.Context, lastCheck *time.Time) {
	c.updateTick(ctx, lastCheck)
	c.testAlertTick(ctx)
	c.reportTick(ctx, time.Now())
	c.remoteIntrusionAlerts(ctx)
	if c.Notifier != nil {
		if err := c.Notifier.Machines(ctx, time.Now()); err != nil {
			slog.Warn("alerte machine silencieuse", "erreur", err)
		}
		if err := c.Notifier.Access(ctx); err != nil {
			slog.Warn("alerte d'accès au dashboard", "erreur", err)
		}
	}
}

// nextScan : l'analyse à lancer, due ou demandée par le dashboard (une demande d'analyse
// complète l'emporte). Des cibles à revérifier sans analyse complète à faire donnent une
// analyse de ces cibles (KindTarget), dont le rapprochement vaut celui d'un tour « match ».
// Une analyse complète ne prend pas les revérifications : elle ne dit pas quelles cibles
// elle n'a pas pu relire (machine injoignable, image illisible…), et une revérification
// conclurait sur des paquets anciens. Elles restent demandées pour le tour suivant.
func (c *Collector) nextScan(ctx context.Context, scanEvery, matchEvery time.Duration) (kind string, targets []string, requested bool) {
	kind, err := c.due(ctx, scanEvery, matchEvery)
	if err != nil {
		slog.Error("lecture de la base", "erreur", err)
	}
	reqKind, _ := c.Store.TakeScanRequests(ctx)
	if reqKind == KindFull || kind == "" {
		kind = reqKind
	}
	if kind == KindFull {
		return kind, nil, reqKind != ""
	}
	targets, err = c.Store.TakeTargetScans(ctx)
	if err != nil {
		slog.Error("revérifications demandées", "erreur", err)
	}
	if len(targets) > 0 {
		kind = KindTarget
	}
	return kind, targets, reqKind != "" || len(targets) > 0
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

// stateError : état « en échec » d'une demande ou d'un tour (méta, analyse, PR).
const stateError = "error"
