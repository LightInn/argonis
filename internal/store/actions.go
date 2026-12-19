package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/osv-scalibr/semantic"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// Actions : ce que vous pouvez faire, plutôt que la liste des failles.
//
// Une faille n'est pas une tâche : la même mise à jour d'image en corrige cent, et une
// dépendance indirecte ne se met pas à jour à la main. Chaque constat est rangé sous le
// geste qui le corrige :
//
//   - hôte : mettre à jour ses paquets système ;
//   - image utilisée telle quelle : passer à une version plus récente de l'image ;
//   - image que vous construisez, paquets système ou fournis par l'image de base :
//     la reconstruire sur une base à jour ;
//   - dépendance directe de votre application : la mettre à jour (version donnée) ;
//   - dépendances indirectes : rafraîchir le lockfile, ou mettre à jour les dépendances
//     directes qui les tirent.
//
// Un constat sans version corrigée publiée n'appelle aucun geste : il est compté « en
// attente ». Seule exception, une faille exploitée en vrai sur une cible exposée : réduire
// l'exposition en attendant devient une action.
const (
	ActHost     = "host"
	ActImage    = "image"
	ActRebuild  = "rebuild"
	ActDep      = "dep"
	ActDeps     = "deps"
	ActMitigate = "mitigate"
)

// Action est un geste à faire et ce qu'il corrige.
type Action struct {
	ID            string
	Kind          string
	Title         string
	Project       string // projet (ou machine) concerné
	Targets       []ActionTarget
	Ecosystem     string
	Package       string   // dépendance directe : le paquet
	From, To      string   // dépendance directe : version installée → version qui corrige tout ; image : tag actuel → plus récent connu
	Via           []string // dépendances indirectes : dépendances directes qui les tirent (les plus fréquentes)
	Vulns         []string // failles corrigées (identifiants, au plus 30)
	Fixes         int      // failles distinctes corrigées
	Before        int      // failles distinctes sur ces cibles aujourd'hui
	After         int      // après le geste
	UpTo          bool     // image d'un éditeur : « jusqu'à », selon ce que la nouvelle version embarque
	OnLatest      bool     // image : celle qui tourne est déjà la dernière version connue, les failles restantes sont dans l'image elle-même
	VersionCheck  string   // image ou chart : CheckNewer, CheckLatest ou CheckUnknown (vide pour les autres gestes)
	Exploited     int      // failles corrigées exploitées en vrai (KEV)
	Urgent        bool     // corrige une faille pertinente urgente ou exploitée
	Priority      int      // plus haute priorité corrigée
	Steps         []string // comment faire, dans l'ordre
	Command       string   // commande à lancer, s'il y en a une
	Links         []ActionLink
	NoRepo        bool           // aucun dépôt connecté à Argonis
	DeclAmbiguous bool           // plusieurs déclarations possibles, aucune règle ne tranche
	Declared      []ActionDecl   // où la version est écrite dans vos dépôts d'infrastructure (GitOps)
	Deploy        *report.Deploy // déploiement de la première cible (partagé : ne pas modifier)
}

// État de la vérification des versions d'une action d'image ou de chart (Action.VersionCheck).
const (
	CheckNewer   = "newer"   // une version plus récente est connue : à monter
	CheckLatest  = "latest"  // celle qui tourne est la dernière connue : attente de l'éditeur
	CheckUnknown = "unknown" // Argonis n'a pas pu savoir si une version plus récente existe
)

// ActionDecl : une version écrite dans un dépôt surveillé (manifeste, values Helm,
// HelmRelease, Terraform…), avec la mise à jour connue.
type ActionDecl struct {
	Repo, File      string
	Line            int
	Current, Latest string
	Link            string
	Name            string     // image, chart ou composant écrit à cette ligne
	PR              *ActionPR  // la demande de fusion à faire ou à suivre (Renovate)
	PRs             []ActionPR // toutes celles qui touchent cette ligne
}

// ActionPR : une demande de fusion qui modifie la ligne. State : open, draft, conflict, merged.
type ActionPR struct {
	Number         int
	URL, Title, To string
	State          string
	CI             string // success, failure, pending ou ""
}

// ActionTarget est une cible touchée par une action.
type ActionTarget struct{ ID, Name, Node string }

// ActionLink mène là où le geste se fait (Coolify, dépôt).
type ActionLink struct{ Label, URL string }

// ActionPlan est la vue « que faire » : les actions, et ce qui attend un correctif.
type ActionPlan struct {
	Actions          []Action // urgentes d'abord, puis par priorité et nombre de failles corrigées
	Urgent           int      // actions urgentes
	Open             int      // failles distinctes à traiter (hors écartées et non utilisées)
	Fixable          int      // dont corrigeables par une action
	Waiting          int      // sans correctif publié : rien à faire pour l'instant
	WaitingExploited int      // dont exploitées en vrai
}

// Actions calcule le plan d'action. projectFilter non vide restreint à un projet (ou une
// machine pour l'hôte) ; targetFilter à une cible.
func (s *Store) Actions(ctx context.Context, projectFilter, targetFilter string) (ActionPlan, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return ActionPlan{}, err
	}
	// Calculé une fois par génération : une requête annulée ne doit pas laisser son erreur aux suivantes.
	sn.actionsOnce.Do(func() { sn.actions, sn.actionsErr = s.buildActions(context.WithoutCancel(ctx), sn) })
	if sn.actionsErr != nil {
		return ActionPlan{}, sn.actionsErr
	}
	p := sn.actions
	if projectFilter == "" && targetFilter == "" {
		p.Actions = slices.Clone(p.Actions)
		return p, nil
	}
	out := ActionPlan{}
	for _, a := range p.Actions {
		if projectFilter != "" && a.Project != projectFilter {
			continue
		}
		if targetFilter != "" && !slices.ContainsFunc(a.Targets, func(t ActionTarget) bool { return t.ID == targetFilter }) {
			continue
		}
		out.Actions = append(out.Actions, a)
		if a.Urgent {
			out.Urgent++
		}
	}
	return out, nil
}

type targetLinks struct {
	coolify, repo string
}

// bumpIndex : les mises à jour connues, par image (nom normalisé) et par chart Helm.
type bumpIndex struct {
	running  map[string]Bump       // conteneurs en cours : dernière version publiée
	declared map[string][]Bump     // images écrites dans un dépôt
	charts   map[string][]Bump     // charts Helm écrits dans un dépôt (nom court du chart)
	prs      map[string][]ActionPR // demandes de fusion par déclaration (id de Bump)
	verified map[string]string     // vérifications des versions de ce qui tourne (genre|nom|version → dernière), même « à jour »
	merged   []RepoPR              // PR fusionnées récemment, pour les rattacher à la version qui tourne
	hasRepos bool
	rules    []RepoMapRule // rattachement dépôt → cible choisi par l'utilisateur
}

func (s *Store) actionLinks(ctx context.Context) (map[string]targetLinks, *bumpIndex, error) {
	links := map[string]targetLinks{}
	if err := s.each(ctx, `SELECT t.id, COALESCE(c.link, ''), COALESCE(NULLIF(c.git_repository, ''), t.coolify_git), COALESCE(c.git_branch, '')
FROM targets t LEFT JOIN coolify_resources c ON c.uuid = t.coolify_uuid AND t.coolify_uuid <> ''`, func(r *sql.Rows) error {
		var id, link, repo, branch string
		if err := r.Scan(&id, &link, &repo, &branch); err != nil {
			return err
		}
		// coolify_git vaut « dépôt branche @commit ».
		if f := strings.Fields(repo); len(f) > 0 {
			repo = f[0]
			if branch == "" && len(f) > 1 && !strings.HasPrefix(f[1], "@") {
				branch = f[1]
			}
		}
		links[id] = targetLinks{coolify: link, repo: RepoURL(repo, branch)}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	idx := &bumpIndex{running: map[string]Bump{}, declared: map[string][]Bump{}, charts: map[string][]Bump{}}
	var err error
	if idx.verified, err = s.latestVersionIndex(ctx); err != nil {
		return nil, nil, err
	}
	if raw, err := s.Meta(ctx, MetaRepoMap); err == nil {
		idx.rules = ParseRepoMap(raw)
	}
	if n, _ := s.Meta(ctx, MetaRepoCount); n != "" && n != "0" {
		idx.hasRepos = true
	}
	idx.prs = map[string][]ActionPR{}
	rprs, err := s.RepoPRs(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range rprs {
		if p.Merged {
			idx.merged = append(idx.merged, p)
		}
	}
	bs, err := s.Bumps(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	for _, b := range bs {
		if b.Latest == "" {
			continue
		}
		if b.Repo != "" {
			idx.prs[b.ID] = prsFor(b, rprs)
		}
		switch {
		case b.Kind == "image" && b.Repo == "":
			idx.running[NormImage(b.Name)] = b
		case b.Kind == "image":
			k := NormImage(b.Name)
			idx.declared[k] = append(idx.declared[k], b)
		case b.Kind == "helm":
			k := chartKey(b.Name)
			idx.charts[k] = append(idx.charts[k], b)
		}
	}
	return links, idx, nil
}

// NormImage : le même nom pour « nginx », « docker.io/library/nginx » et
// « index.docker.io/library/nginx », sans tag ni condensat.
func NormImage(ref string) string {
	n, _ := imageName(strings.ToLower(strings.TrimSpace(ref)))
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		n = strings.TrimPrefix(n, p)
	}
	return strings.TrimPrefix(n, "library/")
}

// chartKey : « oci://registry-1.docker.io/bitnamicharts/postgresql » ou
// « bitnami/postgresql » → « postgresql ».
func chartKey(name string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "/"))
	return name[strings.LastIndex(name, "/")+1:]
}

// RepoURL fait une adresse web d'un dépôt git (« owner/repo », URL https ou ssh).
func RepoURL(repo, branch string) string {
	repo = strings.TrimSpace(strings.TrimSuffix(repo, ".git"))
	switch {
	case repo == "":
		return ""
	case strings.HasPrefix(repo, "git@"):
		host, p, _ := strings.Cut(strings.TrimPrefix(repo, "git@"), ":")
		repo = "https://" + host + "/" + p
	case !strings.Contains(repo, "://"):
		repo = "https://github.com/" + strings.TrimPrefix(repo, "/")
	}
	if !strings.HasPrefix(repo, "http") {
		return ""
	}
	if branch != "" && strings.Contains(repo, "github.com/") {
		repo += "/tree/" + branch
	}
	return repo
}

// imageName : « ghcr.io/x/runner:2.3@sha256:… » → « ghcr.io/x/runner », et le tag.
func imageName(ref string) (name, tag string) {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, ""
}

type actAcc struct {
	a        Action
	vulns    map[string]bool
	targets  map[string]bool
	via      map[string]int
	fixes    []string // versions corrigées vues (dépendance directe)
	ecos     map[string]bool
	pkgs     map[string]bool
	managers map[string]bool
	// reboot : une cible de l'action attend un redémarrage ; userland : l'action touche autre
	// chose que le noyau (alors la mise à jour des paquets reste à faire).
	reboot, userland bool
}

func (s *Store) buildActions(ctx context.Context, sn *snapshot) (ActionPlan, error) {
	links, bumps, err := s.actionLinks(ctx)
	if err != nil {
		return ActionPlan{}, err
	}
	now := time.Now()
	hostCmds := s.HostCommands(ctx)
	acc := map[string]*actAcc{}
	scopeVulns := map[string]map[string]bool{} // cible → failles distinctes ouvertes
	open, fixable, waiting, waitingKEV := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	fixableBy := map[string]map[string]bool{} // faille corrigeable → gestes qui la corrigent
	kevVuln := map[string]bool{}
	for i := range sn.findings {
		f := &sn.findings[i]
		if f.dismissedAt(now) || f.Relevance == relevance.Unused {
			continue
		}
		key := f.VulnID
		open[key] = true
		if scopeVulns[f.TargetID] == nil {
			scopeVulns[f.TargetID] = map[string]bool{}
		}
		scopeVulns[f.TargetID][key] = true
		relevant := f.Relevance == relevance.Relevant
		if f.Fixed == "" {
			waiting[key] = true
			if f.KEV {
				waitingKEV[key] = true
			}
			if relevant && f.KEV && f.Exposed {
				s.addAction(acc, mitigateKey(f), f, links, bumps)
			}
			continue
		}
		fixable[key] = true
		ak := actionKey(f)
		if fixableBy[key] == nil {
			fixableBy[key] = map[string]bool{}
		}
		fixableBy[key][ak] = true
		kevVuln[key] = kevVuln[key] || f.KEV
		s.addAction(acc, ak, f, links, bumps)
	}
	// Une image déjà à la dernière version publiée n'a plus de geste : le correctif existe en amont
	// (Debian…) mais l'éditeur ne l'a pas encore livré. Ces failles sont « en attente », comme celles
	// sans correctif, et l'action quitte la liste. Une faille que d'autres gestes corrigent reste à faire.
	for k, x := range acc {
		if !x.a.OnLatest {
			continue
		}
		for v := range x.vulns {
			delete(fixableBy[v], k)
		}
		delete(acc, k)
	}
	for v, by := range fixableBy {
		if len(by) == 0 {
			delete(fixable, v)
			waiting[v] = true
			if kevVuln[v] {
				waitingKEV[v] = true
			}
		}
	}
	for k := range fixable {
		delete(waiting, k)
		delete(waitingKEV, k)
	}

	plan := ActionPlan{Open: len(open), Fixable: len(fixable), Waiting: len(waiting), WaitingExploited: len(waitingKEV)}
	for _, x := range acc {
		a := x.a
		before := map[string]bool{}
		for t := range x.targets {
			for v := range scopeVulns[t] {
				before[v] = true
			}
		}
		a.Before, a.Fixes = len(before), len(x.vulns)
		a.After = max(a.Before-a.Fixes, 0)
		for v := range x.vulns {
			a.Vulns = append(a.Vulns, v)
		}
		slices.Sort(a.Vulns)
		if len(a.Vulns) > 30 {
			a.Vulns = a.Vulns[:30]
		}
		slices.SortFunc(a.Targets, func(p, q ActionTarget) int { return cmp.Compare(p.Name, q.Name) })
		if a.Kind == ActDep {
			a.To = highestVersion(x.fixes, a.Ecosystem)
			a.Title = "Mettre à jour " + a.Package + " " + a.From + " → " + a.To
			if a.Package == goStdlib && a.Ecosystem == ecoGo {
				a.From = ""
				a.Title = "Recompiler avec Go " + strings.TrimPrefix(a.To, "v") + " ou plus récent"
			}
		}
		if a.Kind == ActDeps && len(x.via) > 0 {
			type kv struct {
				k string
				n int
			}
			var vs []kv
			for k, n := range x.via {
				vs = append(vs, kv{k, n})
			}
			slices.SortFunc(vs, func(p, q kv) int { return cmp.Or(cmp.Compare(q.n, p.n), cmp.Compare(p.k, q.k)) })
			for _, v := range vs[:min(len(vs), 5)] {
				a.Via = append(a.Via, v.k)
			}
		}
		a.Steps, a.Command = howTo(&a, x, hostCmds)
		plan.Actions = append(plan.Actions, a)
		if a.Urgent {
			plan.Urgent++
		}
	}
	slices.SortFunc(plan.Actions, func(p, q Action) int {
		return cmp.Or(boolCmp(q.Urgent, p.Urgent), cmp.Compare(q.Exploited, p.Exploited), cmp.Compare(q.Priority, p.Priority),
			cmp.Compare(q.Fixes, p.Fixes), cmp.Compare(p.Title, q.Title))
	})
	return plan, nil
}

func boolCmp(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// scopeOf : les cibles d'une même image construite par vous (répliques) partagent leurs actions.
func scopeOf(f *Finding) string {
	// Deux applications construites depuis le même dépôt (ex. production et préproduction
	// d'une même image) se corrigent par le même geste.
	if r := gitRepo(f); f.Kind == KindContainer && r != "" {
		return f.Node + "|git:" + strings.ToLower(r)
	}
	if f.Kind == KindContainer && f.Image != "" {
		return f.Node + "|" + NormImage(f.Image)
	}
	return f.TargetID
}

func mitigateKey(f *Finding) string { return ActMitigate + "|" + f.TargetID }

func actionKey(f *Finding) string {
	switch {
	case f.Kind != KindContainer:
		if isOSPackage(f) {
			return ActHost + "|" + f.TargetID
		}
	case f.Origin == OriginUsed:
		// Logiciel tiers installé par un chart Helm : c'est le chart qui se met à jour (il
		// choisit l'image), pas l'image seule.
		if f.Deploy != nil && f.Deploy.Chart != "" {
			return ActImage + "|chart:" + chartKey(f.Deploy.Chart)
		}
		return ActImage + "|" + NormImage(f.Image)
	case isOSPackage(f):
		return ActRebuild + "|" + scopeOf(f)
	}
	if f.Ecosystem == ecoGo && f.Package == goStdlib {
		// La bibliothèque standard vient de la version de Go qui a compilé le binaire.
		return ActDep + "|" + scopeOf(f) + "|Go|stdlib"
	}
	if f.Dep == "direct" {
		return ActDep + "|" + scopeOf(f) + "|" + f.Ecosystem + "|" + f.Package + "|" + f.Version
	}
	return ActDeps + "|" + scopeOf(f) + "|" + f.Ecosystem
}

func isOSPackage(f *Finding) bool {
	return f.Dep == "system" || osEcosystem(f.Ecosystem)
}

// osEcosystem : paquets système (le même critère que l'inventaire).
func osEcosystem(eco string) bool {
	base, _, _ := strings.Cut(eco, ":")
	switch base {
	case ecoNpm, ecoPyPI, ecoGo, ecoMaven, ecoCrates, ecoRubyGems, ecoPackagist, ecoNuGet, "Hex", "Pub", "CRAN", "SwiftURL", "Hackage", "GitHub Actions", "Bitnami", "":
		return false
	}
	return true
}

func projectOf(f *Finding) string {
	switch {
	case f.Project != "":
		return f.Project
	case f.CoolifyProject != "":
		return f.CoolifyProject
	case f.Kind == KindHost:
		return f.Node
	}
	return f.TargetName
}

func (s *Store) addAction(acc map[string]*actAcc, key string, f *Finding, links map[string]targetLinks, bumps *bumpIndex) {
	x := acc[key]
	if x == nil {
		kind, _, _ := strings.Cut(key, "|")
		x = &actAcc{
			a:     Action{ID: key, Kind: kind, Project: projectOf(f), Ecosystem: f.Ecosystem},
			vulns: map[string]bool{}, targets: map[string]bool{}, via: map[string]int{}, ecos: map[string]bool{}, pkgs: map[string]bool{}, managers: map[string]bool{},
		}
		a := &x.a
		img, tag := imageName(f.Image)
		switch kind {
		case ActHost:
			a.Title = "Mettre à jour les paquets système de " + f.TargetName
		case ActImage:
			a.UpTo = true
			if d := f.Deploy; d != nil && d.Chart != "" && strings.Contains(key, "|chart:") {
				a.Title = "Mettre à jour le chart Helm " + d.Chart
				a.Package, a.From = d.Chart, d.ChartVersion
				ms, amb := declaredFor(f, bumps.charts[chartKey(d.Chart)], bumps.rules)
				a.addDeclared(bumps, ms, amb)
				// L'image épinglée dans les values de cette même release prime sur le chart : c'est
				// son tag qu'il faut monter (le chart n'y est pour rien).
				a.addPins(bumps, f, bumps.declared[NormImage(img)])
				a.NoRepo = !bumps.hasRepos
				a.addMerged(bumps, f, img, tag)
				a.useVerified(bumps.verified["helm|"+chartKey(d.Chart)+"|"+d.ChartVersion])
				a.markChartOnLatest()
				if !newerVersion(a.To, a.From) {
					a.To = ""
				}
				a.setVersionCheck()
				break
			}
			a.Title = "Mettre à jour l'image " + img
			a.From = tag
			if b, ok := bumps.running[NormImage(img)]; ok {
				a.To = b.Latest
			} else {
				a.useVerified(bumps.verified["image|"+NormImage(img)+"|"+tag])
			}
			ms, amb := declaredFor(f, bumps.declared[NormImage(img)], bumps.rules)
			a.addDeclared(bumps, ms, amb)
			a.addMerged(bumps, f, img, tag)
			a.NoRepo = !bumps.hasRepos
			a.markOnLatest()
			// La vérification des versions a pu passer avant que l'image ne soit montée : sa
			// « dernière version » est alors celle qui tourne déjà, voire plus ancienne.
			if !newerVersion(a.To, a.From) {
				a.To = ""
			}
			a.setVersionCheck()
		case ActRebuild:
			a.Title = "Reconstruire l'image de " + displayScope(f) + " sur une base à jour"
		case ActDep:
			a.Package, a.From = f.Package, f.Version
		case ActDeps:
			a.Title = "Mettre à jour les dépendances " + ecoLabel(f.Ecosystem) + " indirectes de " + displayScope(f)
			if f.Dep == "" {
				a.Title = "Mettre à jour les dépendances " + ecoLabel(f.Ecosystem) + " de " + displayScope(f)
			}
		case ActMitigate:
			a.Title = "Réduire l'exposition de " + displayTarget(f) + " en attendant un correctif"
		}
		a.Deploy = f.Deploy
		// Votre image est écrite dans un dépôt GitOps : après reconstruction, y monter le tag.
		if (kind == ActRebuild || kind == ActDep || kind == ActDeps) && f.Kind == KindContainer && f.Image != "" {
			ms, amb := declaredFor(f, bumps.declared[NormImage(img)], bumps.rules)
			for _, b := range ms {
				a.Declared = append(a.Declared, bumps.declOf(b))
			}
			a.DeclAmbiguous = amb
		}
		acc[key] = x
	}
	a := &x.a
	if !x.targets[f.TargetID] {
		x.targets[f.TargetID] = true
		a.Targets = append(a.Targets, ActionTarget{ID: f.TargetID, Name: displayTarget(f), Node: f.Node})
		if l := links[f.TargetID]; l.coolify != "" && !hasLink(a.Links, l.coolify) {
			a.Links = append(a.Links, ActionLink{Label: "Coolify : " + displayTarget(f), URL: l.coolify})
		}
		if l := links[f.TargetID]; l.repo != "" && a.Kind != ActImage && !hasLink(a.Links, l.repo) {
			a.Links = append(a.Links, ActionLink{Label: "Dépôt", URL: l.repo})
		}
	}
	if !x.vulns[f.VulnID] {
		x.vulns[f.VulnID] = true
		if f.KEV {
			a.Exploited++
		}
	}
	if f.Relevance == relevance.Relevant && (f.KEV || f.Priority >= 70) {
		a.Urgent = true
	}
	if f.Relevance == relevance.Relevant || a.Kind == ActImage {
		a.Priority = max(a.Priority, f.Priority)
	}
	if f.Fixed != "" {
		for _, v := range strings.Split(f.Fixed, ", ") {
			if !slices.Contains(x.fixes, v) {
				x.fixes = append(x.fixes, v)
			}
		}
	}
	for _, v := range f.Via {
		x.via[v]++
	}
	x.ecos[f.Ecosystem] = true
	x.pkgs[f.Package] = true
	if f.rebootPending {
		x.reboot = true
	}
	if !isKernelSource(f.Package) {
		x.userland = true
	}
	for _, l := range f.Locations {
		switch {
		case strings.HasSuffix(l, "pnpm-lock.yaml") || strings.Contains(l, "/.pnpm/"):
			x.managers["pnpm"] = true
		case strings.HasSuffix(l, "yarn.lock"):
			x.managers["yarn"] = true
		case strings.HasSuffix(l, "poetry.lock"):
			x.managers["poetry"] = true
		case strings.HasSuffix(l, "uv.lock"):
			x.managers["uv"] = true
		}
	}
}

// newerVersion dit si to est une montée par rapport à from. Un tag qui ne se compare pas
// (latest, branche) laisse passer to, sauf s'il est identique.
func newerVersion(to, from string) bool {
	if to == "" || to == from {
		return false
	}
	tv, ok1 := bump.ParseVersion(to)
	fv, ok2 := bump.ParseVersion(from)
	if !ok1 || !ok2 {
		return true
	}
	return bump.Compare(tv, fv) > 0
}

// markOnLatest : l'image qui tourne est exactement la plus récente version connue (la plus haute
// de celles vues par la vérification des versions et par les dépôts). Aucune version n'est alors à
// monter : ce que le dernier balayage des dépôts dit encore (« vx → vy », PR fusionnée « en attente
// du déploiement ») date d'avant le déploiement. Une « dernière version » plus ancienne que celle qui
// tourne vient d'une vérification périmée : on n'en conclut rien, pas plus que sans version connue.
func (a *Action) markOnLatest() {
	newest := a.To
	for _, d := range a.Declared {
		if newerVersion(d.Latest, cmpStr(newest, a.From)) {
			newest = d.Latest
		}
	}
	if newest == "" || !sameVersion(newest, a.From) {
		return
	}
	a.OnLatest = true
	a.Declared = slices.DeleteFunc(a.Declared, func(d ActionDecl) bool { return !newerVersion(d.Latest, a.From) })
	a.DeclAmbiguous = a.DeclAmbiguous && len(a.Declared) > 0
}

// useVerified retient la dernière version vérifiée auprès du registre (même « à jour ») quand
// aucune version plus récente n'est déjà connue par ailleurs.
func (a *Action) useVerified(latest string) {
	if latest != "" && (a.To == "" || newerVersion(latest, a.To)) {
		a.To = latest
	}
}

// markChartOnLatest : comme markOnLatest, pour un chart. Il faut en plus qu'aucune ligne de dépôt
// de cette release (le chart lui-même, ou une image épinglée dans ses values) n'ait de version plus
// récente : sinon il reste un geste à faire.
func (a *Action) markChartOnLatest() {
	if a.To == "" || !sameVersion(a.To, a.From) {
		return
	}
	for _, d := range a.Declared {
		if newerVersion(d.Latest, d.Current) {
			return
		}
	}
	a.OnLatest = true
	a.Declared = nil
	a.DeclAmbiguous = false
}

// setVersionCheck dit ce qu'Argonis sait de la dernière version : à monter, déjà à jour ou inconnue.
func (a *Action) setVersionCheck() {
	switch {
	case a.OnLatest:
		a.VersionCheck = CheckLatest
	case a.To != "" && newerVersion(a.To, a.From):
		a.VersionCheck = CheckNewer
	default:
		a.VersionCheck = CheckUnknown
	}
}

// sameVersion : deux écritures de la même version (« v1.2.0 » et « 1.2.0 »), sans rien déduire de
// deux textes qui ne sont pas des versions (« latest », « main »).
func sameVersion(x, y string) bool {
	if x == y {
		return x != "" && x != floatingTag // un tag flottant ne prouve jamais qu'on est à jour
	}
	vx, okx := bump.ParseVersion(x)
	vy, oky := bump.ParseVersion(y)
	return okx && oky && bump.Compare(vx, vy) == 0
}

// addDeclared ajoute les déclarations rattachées à cette cible et la version la plus récente connue.
func (a *Action) addDeclared(idx *bumpIndex, ms []Bump, ambiguous bool) {
	for _, b := range ms {
		a.To = cmp.Or(a.To, b.Latest)
		a.Declared = append(a.Declared, idx.declOf(b))
	}
	a.DeclAmbiguous = ambiguous
}

// addPins : les images épinglées dans les values de la release Flux de cette cible (même nom,
// même espace de noms), avec le même rattachement que les autres déclarations.
func (a *Action) addPins(idx *bumpIndex, f *Finding, pins []Bump) {
	var own []Bump
	for _, b := range pins {
		d := f.Deploy
		if b.Owner != "" && d != nil && b.Owner == d.Release && (d.Namespace == "" || b.Namespace == "" || b.Namespace == d.Namespace) {
			own = append(own, b)
		}
	}
	ms, amb := declaredFor(f, own, idx.rules)
	for _, b := range ms {
		a.Declared = append(a.Declared, idx.declOf(b))
	}
	a.DeclAmbiguous = a.DeclAmbiguous || amb
}

// addMerged : une PR fusionnée dont l'ancienne version est celle qui tourne encore attend son
// déploiement. Le dépôt est déjà à jour : on la rattache à la version en cours, par le même
// rattachement que les déclarations (règles, nom du cluster). Si plusieurs dépôts ou fichiers
// restent possibles, on ne la présente pas : mieux vaut se taire que dire le contraire.
func (a *Action) addMerged(idx *bumpIndex, f *Finding, image, tag string) {
	if tag == "" {
		return
	}
	type hit struct {
		p RepoPR
		c PRChange
	}
	var cands []Bump
	hits := map[string]hit{}
	for _, p := range idx.merged {
		for _, c := range p.Changes {
			if !bump.Matches(bump.Change{File: c.File, Old: c.Old, New: c.New, Context: c.Context}, bump.Dep{Name: image, Current: tag, File: c.File}) {
				continue
			}
			id := p.Scope + "#" + strconv.Itoa(p.Number) + "#" + c.File
			cands = append(cands, Bump{ID: id, Scope: p.Scope, File: c.File, Name: image})
			hits[id] = hit{p, c}
		}
	}
	ms, amb := declaredFor(f, cands, idx.rules)
	if amb || len(ms) != 1 {
		return
	}
	h := hits[ms[0].ID]
	if slices.ContainsFunc(a.Declared, func(d ActionDecl) bool {
		return slices.ContainsFunc(d.PRs, func(x ActionPR) bool { return x.Number == h.p.Number && d.Repo == h.p.Scope })
	}) {
		return
	}
	pr := actionPR(h.p, h.c)
	a.Declared = append(a.Declared, ActionDecl{Repo: h.p.Scope, File: h.c.File, Current: h.c.Old, Latest: h.c.New, Name: image, PR: &pr, PRs: []ActionPR{pr}})
}

func (idx *bumpIndex) declOf(b Bump) ActionDecl {
	d := ActionDecl{Repo: b.Scope, File: b.File, Line: b.Line, Current: b.Current, Latest: b.Latest, Link: b.Link, Name: b.Name}
	if prs := idx.prs[b.ID]; len(prs) > 0 {
		d.PRs = prs
		d.PR = pickPR(prs, b.Latest)
	}
	return d
}

func actionPR(p RepoPR, c PRChange) ActionPR {
	st := prOpen
	switch {
	case p.Merged:
		st = prMerged
	case p.Draft:
		st = "draft"
	case p.Conflict:
		st = "conflict"
	}
	return ActionPR{Number: p.Number, URL: p.URL, Title: p.Title, To: c.New, State: st, CI: p.CI}
}

// prsFor : les PR qui modifient exactement cette ligne (même fichier, ancienne valeur = version
// actuelle, nom lisible dans le hunk), de la plus petite version à la plus grande.
func prsFor(b Bump, all []RepoPR) []ActionPR {
	dep := bump.Dep{Kind: b.Kind, Name: b.Name, Current: b.Current, File: b.File}
	var out []ActionPR
	for _, p := range all {
		if p.Scope != b.Scope {
			continue
		}
		for _, c := range p.Changes {
			if bump.Matches(bump.Change{File: c.File, Old: c.Old, New: c.New, Context: c.Context}, dep) {
				out = append(out, actionPR(p, c))
			}
		}
	}
	slices.SortFunc(out, func(x, y ActionPR) int {
		vx, okx := bump.ParseVersion(x.To)
		vy, oky := bump.ParseVersion(y.To)
		if okx && oky {
			return bump.Compare(vx, vy)
		}
		return strings.Compare(x.To, y.To)
	})
	return out
}

// pickPR met en avant la plus petite PR qui atteint la dernière version, sinon la plus haute ;
// les PR fusionnées ne passent qu'à défaut d'une PR à fusionner.
func pickPR(prs []ActionPR, latest string) *ActionPR {
	var live []ActionPR
	for _, p := range prs {
		if p.State != prMerged {
			live = append(live, p)
		}
	}
	if len(live) == 0 {
		live = prs
	}
	if lv, ok := bump.ParseVersion(latest); ok {
		for _, p := range live {
			if v, ok := bump.ParseVersion(p.To); ok && bump.Compare(v, lv) >= 0 {
				p := p
				return &p
			}
		}
	}
	p := live[len(live)-1]
	return &p
}

func hasLink(ls []ActionLink, u string) bool {
	return slices.ContainsFunc(ls, func(l ActionLink) bool { return l.URL == u })
}

// gitRepo : le dépôt seul (coolify_git vaut « dépôt branche @commit »).
func gitRepo(f *Finding) string {
	r, _, _ := strings.Cut(strings.TrimSpace(f.CoolifyGit), " ")
	return strings.TrimSuffix(r, ".git")
}

// displayScope : le dépôt quand plusieurs applications en sont construites, sinon la cible.
func displayScope(f *Finding) string {
	if r := gitRepo(f); f.Kind == KindContainer && r != "" {
		return r[strings.LastIndexAny(r, "/:")+1:]
	}
	return displayTarget(f)
}

func displayTarget(f *Finding) string {
	if f.CoolifyName != "" {
		return f.CoolifyName
	}
	return f.TargetName
}

func ecoLabel(eco string) string {
	switch eco {
	case ecoPyPI:
		return "Python"
	case ecoCrates:
		return "Rust"
	case ecoPackagist:
		return "PHP"
	case ecoRubyGems:
		return "Ruby"
	case ecoNuGet:
		return ".NET"
	}
	return eco
}

// highestVersion : la plus haute des versions corrigées, celle qui corrige toutes les failles.
func highestVersion(vs []string, eco string) string {
	best := ""
	var bestV semantic.Version
	for _, v := range vs {
		pv, err := semantic.Parse(v, eco)
		if err != nil {
			if best == "" {
				best = v
			}
			continue
		}
		if bestV == nil {
			best, bestV = v, pv
			continue
		}
		if c, err := pv.Compare(bestV); err == nil && c > 0 {
			best, bestV = v, pv
		}
	}
	return best
}

// howTo : les étapes, et la commande quand il y en a une.
func howTo(a *Action, x *actAcc, hostCmds map[string]string) ([]string, string) {
	target, node, id := "", "", ""
	if len(a.Targets) > 0 {
		target, node, id = a.Targets[0].Name, a.Targets[0].Node, a.Targets[0].ID
	}
	switch a.Kind {
	case ActHost:
		return hostSteps(a, x, target, hostCommandFor(hostCmds, node, target, id))
	case ActImage:
		return imageSteps(a)
	case ActRebuild:
		steps := append([]string{
			"Les paquets viennent de l'image de base (ligne FROM du Dockerfile) : la reconstruire sans cache récupère leurs correctifs.",
			"Si la base est figée sur une ancienne version (ex. node:18), passer à une version maintenue.",
		}, redeploySteps(a)...)
		return steps, "docker build --pull --no-cache ."
	case ActDep:
		if a.Package == goStdlib && a.Ecosystem == ecoGo {
			return []string{
				"Ces failles sont dans la bibliothèque standard de Go, figée dans le binaire à la compilation.",
				"Monter la version de Go de l'image de build (ligne FROM golang:… du Dockerfile, ou directive go/toolchain de go.mod), puis reconstruire.",
			}, "go mod edit -toolchain=go" + strings.TrimPrefix(a.To, "v")
		}
		return append([]string{"Dépendance déclarée par votre projet : mettre à jour sa version et tester."}, redeploySteps(a)...), depCommand(a, x)
	case ActDeps:
		steps := []string{"Ces paquets ne sont pas déclarés par votre projet : ils arrivent avec d'autres dépendances."}
		if len(a.Via) > 0 {
			steps = append(steps, "Ils viennent surtout de : "+strings.Join(a.Via, ", ")+". Mettre ces dépendances à jour les corrige le plus souvent.")
		}
		steps = append(steps, "Sinon, rafraîchir le lockfile dans les limites des versions déclarées.")
		steps = append(steps, redeploySteps(a)...)
		return steps, depsCommand(a, x)
	case ActMitigate:
		return []string{
			"Aucune version corrigée n'est publiée, et la faille est exploitée en vrai sur une cible joignable d'Internet.",
			"Retirer le port public, placer la cible derrière une authentification ou un VPN, ou l'arrêter si la coupure est tolérable.",
		}, ""
	}
	return nil, ""
}

func orLatest(s string) string {
	if s == "" {
		return floatingTag
	}
	return s
}

func hasPrefixKey(m map[string]bool, p string) bool {
	for k := range m {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func depCommand(a *Action, x *actAcc) string {
	p, v := a.Package, a.To
	switch a.Ecosystem {
	case ecoNpm:
		switch {
		case x.managers["pnpm"]:
			return "pnpm add " + p + "@" + v
		case x.managers["yarn"]:
			return "yarn add " + p + "@" + v
		}
		return "npm install " + p + "@" + v
	case ecoPyPI:
		switch {
		case x.managers["poetry"]:
			return "poetry add '" + p + ">=" + v + "'"
		case x.managers["uv"]:
			return "uv add '" + p + ">=" + v + "'"
		}
		return "pip install '" + p + ">=" + v + "'  # puis reporter la version dans requirements.txt"
	case ecoGo:
		return "go get " + p + "@v" + strings.TrimPrefix(v, "v") + " && go mod tidy"
	case ecoCrates:
		return "cargo add " + p + "@" + v
	case ecoPackagist:
		return "composer require " + p + ":^" + v
	case ecoRubyGems:
		return "bundle update " + p
	case ecoNuGet:
		return "dotnet add package " + p + " --version " + v
	}
	return ""
}

func depsCommand(a *Action, x *actAcc) string {
	switch a.Ecosystem {
	case ecoNpm:
		switch {
		case x.managers["pnpm"]:
			return "pnpm update"
		case x.managers["yarn"]:
			return "yarn up"
		}
		return "npm update && npm audit fix"
	case ecoPyPI:
		switch {
		case x.managers["poetry"]:
			return "poetry update"
		case x.managers["uv"]:
			return "uv lock --upgrade"
		}
		return "pip install --upgrade -r requirements.txt"
	case ecoGo:
		return "go get -u ./... && go mod tidy"
	case ecoCrates:
		return "cargo update"
	case ecoPackagist:
		return "composer update"
	case ecoRubyGems:
		return "bundle update"
	}
	return ""
}
