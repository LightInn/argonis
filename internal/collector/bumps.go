package collector

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/store"
)

// BumpRepo est un dépôt d'infrastructure à surveiller : manifestes Flux, Terraform,
// Ansible… Il est cloné (URL) ou lu sur place (chemin local).
type BumpRepo struct {
	Name   string
	URL    string // https://github.com/org/gitops.git ; vide si Path est donné
	Path   string // dépôt déjà présent sur la machine
	Branch string
	Group  string // organisation d'un groupe github:org/* (le dépôt est alors résolu par GitHub)
	// GroupKind : la forge du groupe, forge.GitLab ou forge.Forgejo (gitlab:groupe/*,
	// forgejo:organisation/*) ; vide pour GitHub.
	GroupKind string
}

// groupKinds : les préfixes d'un groupe de dépôts, et la forge qui le résout ("" : GitHub).
var groupKinds = []struct{ prefix, kind string }{{"github:", ""}, {"gitlab:", forge.GitLab}, {"forgejo:", forge.Forgejo}}

// groupLabel écrit le groupe comme on le tape (« forgejo:infra/* »).
func (r BumpRepo) groupLabel() string {
	for _, g := range groupKinds {
		if g.kind == r.GroupKind {
			return g.prefix + r.Group + "/*"
		}
	}
	return r.Group
}

// ParseBumpRepos lit « nom=url[@branche],nom2=/chemin ».
func ParseBumpRepos(s string) ([]BumpRepo, error) {
	var out []BumpRepo
	for _, item := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		r, err := parseBumpRepo(item)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// parseBumpRepo lit une entrée : github:org/*, gitlab:groupe/*, forgejo:org/*, nom=url[@branche]
// ou nom=/chemin.
func parseBumpRepo(item string) (BumpRepo, error) {
	if r, ok, err := parseBumpGroup(item); ok {
		return r, err
	}
	name, loc, ok := strings.Cut(item, "=")
	if !ok || name == "" || loc == "" {
		return BumpRepo{}, fmt.Errorf("dépôt %q : attendu nom=url ou nom=/chemin", item)
	}
	r := BumpRepo{Name: strings.TrimSpace(name)}
	loc = strings.TrimSpace(loc)
	if i := strings.LastIndex(loc, "@"); i > 0 && !strings.Contains(loc[i:], "/") && strings.Contains(loc[:i], "://") {
		loc, r.Branch = loc[:i], loc[i+1:]
	}
	if strings.Contains(loc, "://") || strings.HasPrefix(loc, "git@") {
		r.URL = loc
	} else {
		r.Path = loc
	}
	return r, nil
}

// parseBumpGroup lit une organisation entière (github:, gitlab:, forgejo:organisation/*) ; ok
// dit si l'entrée en est une.
func parseBumpGroup(item string) (r BumpRepo, ok bool, err error) {
	for _, g := range groupKinds {
		org, found := strings.CutPrefix(item, g.prefix)
		if !found {
			continue
		}
		org = strings.TrimSuffix(org, "/*")
		bad := "/*= "
		if g.kind == forge.GitLab {
			bad = "*= " // un sous-groupe GitLab : groupe/sous-groupe/*
		}
		if org == "" || strings.ContainsAny(org, bad) || strings.HasPrefix(org, "/") || strings.HasSuffix(org, "/") {
			return r, true, fmt.Errorf("groupe %q : attendu %sorganisation/*", item, g.prefix)
		}
		return BumpRepo{Group: org, GroupKind: g.kind}, true, nil
	}
	return r, false, nil
}

// BumperConfig est la configuration du surveillant de versions, remplaçable à chaud.
type BumperConfig struct {
	Repos []BumpRepo
	// Token : jeton GitHub en lecture seule. Il passe par l'environnement du processus git et
	// l'en-tête de l'API, jamais par les arguments (visibles dans la liste des processus).
	Token          string
	Every, PREvery time.Duration // 0 : désactivé
	RepoMap        string        // règles de rattachement dépôt → cible, publiées pour le dashboard
	GitHubBase     string        // API GitHub (vide : https://api.github.com), pour les tests
	// WriteToken et OpenPR : ouvrir des PR depuis Argonis. Le jeton d'écriture (Contents et Pull
	// requests en écriture) ne sert qu'à cela ; sans l'interrupteur, rien n'est jamais écrit.
	WriteToken string
	OpenPR     bool
	// Forge : une forge GitLab ou Forgejo en plus de GitHub (Kind vide : aucune). Son jeton en
	// lecture sert à lister et cloner ses dépôts, par l'environnement de git comme celui de GitHub.
	Forge forge.Client
	// ReadAt : quand les réglages de cette configuration ont été lus (zéro : à l'appel d'Apply).
	// Une demande du dashboard attend une configuration lue après les réglages qu'elle suppose.
	ReadAt time.Time
}

// Bumper surveille les nouvelles versions des composants déployés et les PR de Renovate.
type Bumper struct {
	Store   *store.Store
	Checker *bump.Checker
	Dir     string // où cloner les dépôts
	Workers int

	mu          sync.Mutex
	cfg         BumperConfig
	appliedAt   time.Time // dernière configuration reçue (réglages relus par le collecteur)
	prBusy      atomic.Bool
	testBusy    atomic.Bool
	openBusy    atomic.Bool
	catalogBusy atomic.Bool
	expanded    map[string]expansion
}

const scopeContainers = "conteneurs"

// Apply remplace la configuration (sûr en concurrence) : dépôts, jeton, intervalles. Les
// données d'un dépôt retiré sont purgées.
func (b *Bumper) Apply(ctx context.Context, c BumperConfig) {
	b.mu.Lock()
	oldToken, oldForge := b.cfg.Token, b.cfg.Forge
	b.cfg = c
	b.appliedAt = c.ReadAt
	if b.appliedAt.IsZero() {
		b.appliedAt = time.Now()
	}
	at := b.appliedAt
	b.mu.Unlock()
	if b.Store == nil {
		return
	}
	if c.Token != oldToken || c.Forge.Kind != oldForge.Kind || c.Forge.Base != oldForge.Base || c.Forge.Token != oldForge.Token {
		b.tokenChanged(ctx, c.Token+c.Forge.Token, at)
	}
	if n := strconv.Itoa(len(c.Repos)); true {
		if old, _ := b.Store.Meta(ctx, store.MetaRepoCount); old != n {
			_ = b.Store.SetMeta(ctx, store.MetaRepoCount, n)
			b.Store.TouchData(ctx)
		}
	}
	if old, _ := b.Store.Meta(ctx, store.MetaRepoMap); old != c.RepoMap {
		_ = b.Store.SetMeta(ctx, store.MetaRepoMap, c.RepoMap)
		b.Store.TouchData(ctx) // les actions déjà calculées changent
	}
	// Une liste de dépôts nouvelle ou modifiée se scanne tout de suite, sans attendre le prochain
	// passage (jusqu'à 24 h) : sinon les fichiers et les PR des actions manquent entre-temps.
	if sig := repoSig(c.Repos); sig != "" {
		if old, _ := b.Store.Meta(ctx, store.MetaRepoSig); old != sig {
			_ = b.Store.SetMeta(ctx, store.MetaRepoSig, sig)
			_ = b.Store.SetMeta(ctx, store.MetaBumpRequest, time.Now().UTC().Format(time.RFC3339))
		}
	}
	var keep []string
	for _, r := range c.Repos {
		if r.Group != "" {
			return // les noms issus d'un groupe ne sont connus qu'après l'appel à la forge
		}
		keep = append(keep, r.Name)
	}
	b.purge(ctx, keep)
}

// repoSig résume la liste des dépôts (vide s'il n'y en a pas) ; un condensat, car une adresse
// fournie par l'environnement pourrait porter des identifiants.
func repoSig(repos []BumpRepo) string {
	if len(repos) == 0 {
		return ""
	}
	lines := make([]string, len(repos))
	for i, r := range repos {
		lines[i] = strings.Join([]string{r.Name, r.URL, r.Branch, r.Path, r.Group, r.GroupKind}, "\x00")
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:8])
}

func (b *Bumper) purge(ctx context.Context, keep []string) {
	_ = b.Store.PurgeBumps(ctx, keep)
	_ = b.Store.PurgeRepoPRs(ctx, keep)
}

func (b *Bumper) snapshot() BumperConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg
}

// Loop vérifie à intervalle régulier et à la demande du dashboard.
func (b *Bumper) Loop(ctx context.Context) {
	last, _ := b.Store.Meta(ctx, store.MetaBumpCheckedAt)
	lastBump := store.ParseTime(last)
	lastPRs, _ := b.Store.Meta(ctx, store.MetaPRSyncedAt)
	lastPR := store.ParseTime(lastPRs)
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		cfg := b.snapshot()
		req, _ := b.Store.TakeMeta(ctx, store.MetaBumpRequest)
		if req != "" || (cfg.Every > 0 && time.Since(lastBump) >= cfg.Every) {
			b.full(ctx)
			lastBump = time.Now()
		} else if cfg.Every > 0 && b.containersChanged(ctx) {
			b.containersOnly(ctx)
		}
		b.background(ctx)
		if req != "" || (cfg.PREvery > 0 && time.Since(lastPR) >= cfg.PREvery) {
			b.startPRSync(ctx)
			lastPR = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// full vérifie tous les périmètres ; l'erreur est journalisée, sauf à l'arrêt.
func (b *Bumper) full(ctx context.Context) {
	if err := b.Once(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("surveillance des versions", "erreur", err)
	}
}

// containersOnly revérifie les seuls conteneurs, qui ont changé depuis le dernier tour.
func (b *Bumper) containersOnly(ctx context.Context) {
	e, err := b.Containers(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		slog.Warn("surveillance des versions des conteneurs", "erreur", err)
	case err == nil && e != "":
		slog.Warn("surveillance des versions des conteneurs", "erreur", e)
	}
}

// background lance, s'ils ne tournent pas déjà, les ouvertures de PR et les tests de
// connecteur demandés par le dashboard.
func (b *Bumper) background(ctx context.Context) {
	if b.openBusy.CompareAndSwap(false, true) {
		go func() { defer b.openBusy.Store(false); b.openPRTick(ctx) }()
	}
	if b.testBusy.CompareAndSwap(false, true) {
		go func() { defer b.testBusy.Store(false); b.testTick(ctx) }()
	}
	if b.catalogBusy.CompareAndSwap(false, true) {
		go func() { defer b.catalogBusy.Store(false); b.catalogTick(ctx) }()
	}
}

// Once vérifie tous les périmètres : chaque dépôt, puis les conteneurs en cours.
func (b *Bumper) Once(ctx context.Context) error {
	_ = b.Store.SetMeta(ctx, store.MetaBumpState, "running")
	var errs []string
	repos, warns := b.repos(ctx)
	errs = append(errs, warns...)
	b.publishRepoKeys(ctx, repos)
	for _, r := range repos {
		deps, err := b.repoDeps(ctx, r)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s : %v", r.Name, err))
			continue
		}
		for i := range deps {
			deps[i].Link = FileLink(r.URL, r.Branch, deps[i].File, deps[i].Line)
		}
		if e := b.check(ctx, r.Name, deps); e != "" {
			errs = append(errs, e)
		}
	}
	e, err := b.Containers(ctx)
	if err != nil {
		return err
	}
	if e != "" {
		errs = append(errs, e)
	}
	_ = b.Store.SetMeta(ctx, store.MetaBumpCheckedAt, time.Now().UTC().Format(time.RFC3339))
	state, msg := "ok", strings.Join(errs, " ; ")
	if msg != "" {
		state = stateError
	}
	_ = b.Store.SetMeta(ctx, store.MetaBumpState, state)
	_ = b.Store.SetMeta(ctx, store.MetaBumpMessage, msg)
	return nil
}

// publishRepoKeys publie les dépôts connectés (groupes développés) : un geste de reconstruction
// dit si le dépôt d'où une image est construite l'est (store.MetaRepoKeys).
func (b *Bumper) publishRepoKeys(ctx context.Context, repos []BumpRepo) {
	keys := make([]string, 0, len(repos))
	for _, r := range repos {
		if r.URL != "" {
			keys = append(keys, store.RepoURLKey(r.URL))
		}
	}
	slices.Sort(keys)
	v := strings.Join(slices.Compact(keys), "\n")
	if old, _ := b.Store.Meta(ctx, store.MetaRepoKeys); old != v {
		_ = b.Store.SetMeta(ctx, store.MetaRepoKeys, v)
		b.Store.TouchData(ctx)
	}
}

// Containers vérifie les images des conteneurs en cours, et retient lesquelles c'étaient.
func (b *Bumper) Containers(ctx context.Context) (string, error) {
	images, err := b.Store.RunningImages(ctx)
	if err != nil {
		return "", err
	}
	var deps []bump.Dep
	for _, im := range images {
		// Images déjà épinglées par condensat ou construites localement : rien à surveiller.
		name, tag, ok := splitImageRef(im)
		if !ok {
			continue
		}
		deps = append(deps, bump.Dep{Kind: bump.KindImage, Name: name, Current: tag, File: "conteneur", Repo: ""})
	}
	e := b.check(ctx, scopeContainers, deps)
	if ce, err := b.Charts(ctx); err != nil {
		return e, err
	} else if ce != "" {
		e = strings.TrimSpace(e + " ; " + ce)
		e = strings.TrimPrefix(e, "; ")
	}
	if ctx.Err() == nil {
		_ = b.Store.SetMeta(ctx, store.MetaRunningSig, b.runningSig(ctx, images))
	}
	return e, nil
}

// containersChanged : une image a été montée (ou un conteneur ajouté) depuis la dernière
// vérification. Sans relance, la « dernière version » vue resterait celle d'avant, jusqu'à 24 h.
func (b *Bumper) containersChanged(ctx context.Context) bool {
	old, err := b.Store.Meta(ctx, store.MetaRunningSig)
	if err != nil || old == "" {
		return false // jamais vérifié : le passage régulier s'en charge
	}
	images, err := b.Store.RunningImages(ctx)
	return err == nil && b.runningSig(ctx, images) != old
}

// runningSig résume ce qui tourne : les images, et les charts Helm avec leur version.
func (b *Bumper) runningSig(ctx context.Context, images []string) string {
	charts, _ := b.Store.RunningCharts(ctx)
	digests, _ := b.Store.RunningDigests(ctx)
	if len(charts) == 0 && len(digests) == 0 {
		return imagesSig(images)
	}
	all := slices.Clone(images)
	// Un tag flottant retéléchargé garde son nom : seul le condensat dit que l'image a changé. Un
	// tag numéroté peut suivre sa série (« mariadb:11 ») : tous les condensats comptent.
	for _, d := range digests {
		if _, _, ok := splitImageRef(d.Image); ok {
			all = append(all, d.Image+"@"+d.Digest)
		}
	}
	for _, c := range charts {
		all = append(all, "chart:"+c.Name+"@"+c.Version)
	}
	return imagesSig(all)
}

func imagesSig(images []string) string {
	sum := sha256.Sum256([]byte(strings.Join(images, "\n")))
	return hex.EncodeToString(sum[:8])
}

func splitImageRef(ref string) (name, tag string, ok bool) {
	if strings.Contains(ref, "@sha256:") || strings.HasPrefix(ref, "sha256:") {
		return "", "", false
	}
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon <= slash {
		return ref, "latest", true
	}
	return ref[:colon], ref[colon+1:], true
}

type depKey struct{ kind, name, registry, current string }

// verdict : ce que la vérification a trouvé pour un composant.
type verdict struct {
	u  *bump.Update // mise à jour disponible
	up bool         // vérifiablement à jour
	// Image à tag numéroté : dernière version de sa série (vide : aucune plus récente), série
	// vérifiablement à jour, tag qui suit sa série (« 11 », « 7.2 »).
	series                string
	seriesUp, seriesFloat bool
	missing               bool // le registre ne connaît pas l'image
}

// lookup interroge les sources, en parallèle et sans interroger deux fois le même composant.
// unresolved : composants dont la dernière version n'a pas pu être déterminée sans risque
// (pas une panne, donc pas dans failed).
// pulled : images (sans tag) qui tournent avec un condensat de registre : le registre les a servies,
// un refus de sa part n'en fait pas des images construites sur place.
func (b *Bumper) lookup(ctx context.Context, deps []bump.Dep, pulled map[string]bool) (map[depKey]verdict, []string, map[depKey]bool) {
	lk := lookups{res: map[depKey]verdict{}, failedKeys: map[depKey]bool{}, pulled: pulled}
	var order []depKey
	for _, d := range deps {
		k := depKey{d.Kind, d.Name, d.Registry, d.Current}
		if _, seen := lk.res[k]; !seen {
			lk.res[k] = verdict{}
			order = append(order, k)
		}
	}
	jobs := make(chan depKey)
	var wg sync.WaitGroup
	workers := b.Workers
	if workers <= 0 {
		workers = 6
	}
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := range jobs {
				v, err := b.Checker.Inspect(ctx, bump.Dep{Kind: k.kind, Name: k.name, Registry: k.registry, Current: k.current})
				lk.record(k, verdict{u: v.Update, up: v.UpToDate, series: v.InSeries, seriesUp: v.SeriesUpToDate, seriesFloat: v.SeriesFloating}, err)
			}
		}()
	}
	for _, k := range order {
		select {
		case jobs <- k:
		case <-ctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	return lk.res, lk.failed, lk.failedKeys
}

// lookups rassemble, sous verrou, les réponses des vérifications parallèles.
type lookups struct {
	mu         sync.Mutex
	res        map[depKey]verdict
	failed     []string // erreurs à signaler (pas celles d'un composant introuvable)
	failedKeys map[depKey]bool
	pulled     map[string]bool
}

func (lk *lookups) record(k depKey, v verdict, err error) {
	lk.mu.Lock()
	defer lk.mu.Unlock()
	if err != nil {
		lk.failedKeys[k] = true
		// Image sans hôte ni condensat que Docker Hub ne connaît pas : construite sur place, pas une panne.
		v.missing = errors.Is(err, bump.ErrNotPublished) && !lk.pulled[k.name]
		if !errors.Is(err, bump.ErrUnresolved) && !v.missing {
			lk.failed = append(lk.failed, err.Error())
		}
	}
	lk.res[k] = v
}

// check cherche les nouvelles versions d'une liste de composants.
func (b *Bumper) check(ctx context.Context, scope string, deps []bump.Dep) string {
	var pulled map[string]bool
	if scope == scopeContainers {
		pulled = b.pulledImages(ctx)
	}
	res, failed, failedKeys := b.lookup(ctx, deps, pulled)
	var rows []store.Bump
	for _, d := range deps {
		u := res[depKey{d.Kind, d.Name, d.Registry, d.Current}].u
		if u == nil {
			continue
		}
		rows = append(rows, store.Bump{
			ID: d.ID(), Scope: scope, Repo: d.Repo, File: d.File, Line: d.Line, Kind: d.Kind, Name: d.Name, Registry: d.Registry,
			Constraint: d.Constraint, Current: d.Current, Latest: u.Latest, Type: u.Type, Floating: u.Floating,
			SourceURL: u.SourceURL, URL: u.URL, Notes: u.Notes, Link: d.Link, Owner: d.Owner, Namespace: d.Namespace,
		})
	}
	if ctx.Err() != nil {
		return ""
	}
	if err := b.Store.ReplaceBumps(ctx, scope, rows); err != nil {
		return err.Error()
	}
	if scope == scopeContainers {
		// Les images à jour n'ont pas de mise à jour à lister, mais « vérifiée à jour » n'est pas
		// « jamais vérifiée » : sans cela, une image déjà à la dernière version reste un geste urgent.
		if err := b.recordVerified(ctx, scope, deps, res, failedKeys); err != nil {
			return err.Error()
		}
	}
	if len(failed) > 0 {
		return fmt.Sprintf("%s : %s en échec, dont : %s", scope, count(len(failed), "vérification", "vérifications"), failed[0])
	}
	return ""
}

// pulledImages : les images (sans tag) des conteneurs qui tournent avec un condensat de registre.
func (b *Bumper) pulledImages(ctx context.Context) map[string]bool {
	running, err := b.Store.RunningDigests(ctx)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, r := range running {
		if name, _, ok := splitImageRef(r.Image); ok {
			out[name] = true
		}
	}
	return out
}

// verifiedGrace : une vérification en échec garde le dernier résultat connu pendant ce délai
// (un registre qui répond mal un soir ne doit pas faire revenir les gestes qu'il avait écartés).
const verifiedGrace = 7 * 24 * time.Hour

// recordVerified enregistre, pour chaque composant vérifié, la dernière version connue (la version
// en cours elle-même quand il est à jour). Un composant en échec garde son ancien résultat.
func (b *Bumper) recordVerified(ctx context.Context, scope string, deps []bump.Dep, res map[depKey]verdict, failedKeys map[depKey]bool) error {
	old, err := b.Store.LatestVersions(ctx, scope)
	if err != nil {
		return err
	}
	prev := map[depKey]store.LatestVersion{}
	for _, o := range old {
		prev[depKey{kind: o.Kind, name: o.Name, current: o.Current}] = o
	}
	var rows []store.LatestVersion
	seen := map[depKey]bool{}
	inSeries := map[string]bool{} // images dont le tag suit sa série (« mariadb:11 »)
	for _, d := range deps {
		k := depKey{d.Kind, d.Name, d.Registry, d.Current}
		pk := depKey{kind: d.Kind, name: d.Name, current: d.Current}
		if seen[pk] {
			continue
		}
		seen[pk] = true
		v := res[k]
		if v.seriesFloat {
			inSeries[d.Name+":"+d.Current] = true
		}
		if row, ok := verifiedRow(d, v, failedKeys[k], prev[pk]); ok {
			rows = append(rows, row)
		}
	}
	rows = append(rows, b.floatingRows(ctx, prev, inSeries)...)
	return b.Store.ReplaceLatestVersions(ctx, scope, rows)
}

// verifiedRow : la ligne enregistrée pour une image qui tourne : sa dernière version (et celle de sa
// série), elle-même si elle est à jour, « non publiée » si son registre ne la connaît pas, ou, en
// échec, la réponse précédente tant qu'elle est récente.
func verifiedRow(d bump.Dep, v verdict, failed bool, prev store.LatestVersion) (store.LatestVersion, bool) {
	series := v.series
	if series == "" && (v.seriesUp || v.up) {
		series = d.Current
	}
	row := store.LatestVersion{Kind: d.Kind, Name: d.Name, Current: d.Current, Series: series}
	switch {
	case v.u != nil && !v.u.Floating:
		row.Latest = v.u.Latest
	case v.up:
		row.Latest = d.Current
	case v.missing:
		row.Latest, row.Series = store.NotPublished, ""
	case failed:
		return prev, prev.Latest != "" && time.Since(prev.CheckedAt) < verifiedGrace
	default:
		return row, false
	}
	return row, true
}

// floatingRows vérifie les tags flottants (latest, stable…) des conteneurs en cours : un tel tag
// n'a pas de version à comparer, seul le condensat dit si l'image qui tourne est encore celle que
// le registre sert sous ce tag. Sans cela, « retéléchargez latest » reste affiché après l'avoir fait.
// inSeries : les images (« mariadb:11 ») dont le tag numéroté suit sa série, flottantes elles aussi.
func (b *Bumper) floatingRows(ctx context.Context, prev map[depKey]store.LatestVersion, inSeries map[string]bool) []store.LatestVersion {
	running, err := b.Store.RunningDigests(ctx)
	if err != nil {
		return nil
	}
	var rows []store.LatestVersion
	for _, r := range running {
		name, tag, ok := splitImageRef(r.Image)
		if !ok || (!store.IsFloatingTag(tag) && !inSeries[name+":"+tag]) || stopping(ctx) {
			continue
		}
		cur := store.FloatingRef(tag, r.Digest)
		same, err := b.Checker.PointsTo(ctx, name+":"+tag, r.Digest)
		switch {
		case err != nil:
			// Registre muet ce soir : le dernier résultat connu tient encore quelques jours.
			if o, ok := prev[depKey{kind: bump.KindImage, name: name, current: cur}]; ok && time.Since(o.CheckedAt) < verifiedGrace {
				rows = append(rows, o)
			}
		case same:
			rows = append(rows, store.LatestVersion{Kind: bump.KindImage, Name: name, Current: cur, Latest: cur})
		default:
			rows = append(rows, store.LatestVersion{Kind: bump.KindImage, Name: name, Current: cur, Latest: store.FloatingStale(tag)})
		}
	}
	return rows
}

const scopeCharts = "charts"

// chartsFresh : un chart vérifié depuis moins longtemps n'est pas redemandé à ArtifactHub.
const chartsFresh = 20 * time.Hour

// staleCharts sépare les charts à revérifier (deps) de ceux dont la réponse est encore
// fraîche (keep).
func staleCharts(charts []store.ChartRef, old []store.LatestVersion) (deps []bump.Dep, keep []store.LatestVersion) {
	fresh := map[depKey]store.LatestVersion{}
	for _, o := range old {
		if time.Since(o.CheckedAt) < chartsFresh {
			fresh[depKey{kind: o.Kind, name: o.Name, current: o.Current}] = o
		}
	}
	for _, c := range charts {
		if o, ok := fresh[depKey{kind: bump.KindHelm, name: c.Name, current: c.Version}]; ok {
			keep = append(keep, o)
			continue
		}
		deps = append(deps, bump.Dep{Kind: bump.KindHelm, Name: c.Name, Current: c.Version})
	}
	return deps, keep
}

// chartRow est la ligne enregistrée pour un chart : sa dernière version, lui-même s'il est
// à jour, ou, si la vérification a échoué, la réponse précédente tant qu'elle est récente.
func chartRow(d bump.Dep, v verdict, failed bool, prev map[depKey]store.LatestVersion) (store.LatestVersion, bool) {
	switch {
	case v.u != nil:
		return store.LatestVersion{Kind: d.Kind, Name: d.Name, Current: d.Current, Latest: v.u.Latest}, true
	case v.up:
		return store.LatestVersion{Kind: d.Kind, Name: d.Name, Current: d.Current, Latest: d.Current}, true
	case failed:
		o, ok := prev[depKey{kind: d.Kind, name: d.Name, current: d.Current}]
		return o, ok && time.Since(o.CheckedAt) < verifiedGrace
	}
	return store.LatestVersion{}, false
}

// Charts cherche la dernière version de chaque chart Helm qui tourne, qu'il soit écrit dans un dépôt
// surveillé ou non (un chart sans dépôt connu se cherche sur ArtifactHub). Les résultats récents
// sont gardés : l'API publique est partagée et les charts changent rarement.
func (b *Bumper) Charts(ctx context.Context) (string, error) {
	charts, err := b.Store.RunningCharts(ctx)
	if err != nil {
		return "", err
	}
	old, err := b.Store.LatestVersions(ctx, scopeCharts)
	if err != nil {
		return "", err
	}
	deps, keep := staleCharts(charts, old)
	res, failed, failedKeys := b.lookup(ctx, deps, nil)
	if stopping(ctx) {
		return "", nil // arrêt demandé : rien à enregistrer, ce n'est pas une panne
	}
	prev := map[depKey]store.LatestVersion{}
	for _, o := range old {
		prev[depKey{kind: o.Kind, name: o.Name, current: o.Current}] = o
	}
	rows := keep
	for _, d := range deps {
		k := depKey{d.Kind, d.Name, d.Registry, d.Current}
		if row, ok := chartRow(d, res[k], failedKeys[k], prev); ok {
			rows = append(rows, row)
		}
	}
	if err := b.Store.ReplaceLatestVersions(ctx, scopeCharts, rows); err != nil {
		return "", err
	}
	if len(failed) > 0 {
		return fmt.Sprintf("charts Helm : %s en échec, dont : %s", count(len(failed), "vérification", "vérifications"), failed[0]), nil
	}
	return "", nil
}

// repoDeps met à jour le dépôt (clone ou pull) puis en extrait les composants.
func (b *Bumper) repoDeps(ctx context.Context, r BumpRepo) ([]bump.Dep, error) {
	dir := r.Path
	if r.URL != "" {
		dir = filepath.Join(b.Dir, SafeName(r.Name))
		if err := b.syncRepo(ctx, r, dir); err != nil {
			return nil, err
		}
	}
	return bump.ScanDir(dir, r.Name)
}

// gitAuth : l'en-tête d'authentification de git pour ce dépôt, par l'environnement (jamais
// dans les arguments ni l'adresse) : le jeton GitHub pour github.com, celui de l'autre forge
// pour son hôte (GitLab et Forgejo acceptent le jeton comme mot de passe).
func (b *Bumper) gitAuth(repoURL string) []string {
	c := b.snapshot()
	prefix, user, tok := "https://github.com/", "x-access-token", c.Token
	if f := c.Forge; f.Kind != "" && f.Token != "" && forge.Secure(f.Base) && strings.HasPrefix(repoURL, strings.TrimRight(f.Base, "/")+"/") {
		prefix, user, tok = strings.TrimRight(f.Base, "/")+"/", "oauth2", f.Token
	}
	if tok == "" || !strings.HasPrefix(repoURL, prefix) {
		return nil
	}
	cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + tok))
	return []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http." + prefix + ".extraheader", "GIT_CONFIG_VALUE_0=AUTHORIZATION: basic " + cred}
}

// SafeName : un nom de dépôt utilisable comme nom de dossier.
func SafeName(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' {
			return '_'
		}
		return r
	}, s)
}

func (b *Bumper) syncRepo(ctx context.Context, r BumpRepo, dir string) error {
	git := func(args ...string) error {
		cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // G204 : git en dur, arguments passés sans shell
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		cmd.Env = append(cmd.Env, b.gitAuth(r.URL)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s : %w : %s", args[0], err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		args := []string{"-C", dir, "fetch", "--depth", "1", "origin"}
		if r.Branch != "" {
			args = append(args, r.Branch)
		}
		if err := git(args...); err != nil {
			return err
		}
		return git("-C", dir, "reset", "--hard", "FETCH_HEAD")
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return err
	}
	args := []string{"clone", "--depth", "1"}
	if r.Branch != "" {
		args = append(args, "--branch", r.Branch)
	}
	return git(append(args, r.URL, dir)...)
}

// FileLink : l'adresse web d'une ligne d'un fichier du dépôt (GitHub, GitLab, Gitea,
// Forgejo, Bitbucket). Vide pour un dépôt local ou un hébergeur inconnu.
func FileLink(repoURL, branch, file string, line int) string {
	u := strings.TrimSuffix(strings.TrimSpace(repoURL), ".git")
	if strings.HasPrefix(u, "git@") {
		host, p, _ := strings.Cut(strings.TrimPrefix(u, "git@"), ":")
		u = "https://" + host + "/" + p
	}
	if i := strings.Index(u, "://"); i >= 0 {
		// Retire un éventuel identifiant (https://jeton@github.com/…).
		rest := u[i+3:]
		if at := strings.Index(rest, "@"); at >= 0 && at < strings.Index(rest+"/", "/") {
			rest = rest[at+1:]
		}
		u = "https://" + rest
	}
	if !strings.HasPrefix(u, "https://") || file == "" {
		return ""
	}
	ref := branch
	if ref == "" {
		ref = "HEAD"
	}
	anchor := ""
	if line > 0 {
		anchor = fmt.Sprintf("#L%d", line)
	}
	switch {
	case strings.Contains(u, "gitlab"):
		return u + "/-/blob/" + ref + "/" + file + anchor
	case strings.Contains(u, "bitbucket.org"):
		if line > 0 {
			anchor = fmt.Sprintf("#lines-%d", line)
		}
		return u + "/src/" + ref + "/" + file + anchor
	case strings.Contains(u, "gitea") || strings.Contains(u, "forgejo") || strings.Contains(u, "codeberg.org"):
		return u + "/src/branch/" + ref + "/" + file + anchor
	}
	return u + "/blob/" + ref + "/" + file + anchor
}

// stopping : le collecteur s'arrête (contexte annulé).
func stopping(ctx context.Context) bool { return ctx.Err() != nil }
