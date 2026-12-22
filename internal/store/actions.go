package store

import (
	"cmp"
	"context"
	"database/sql"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	ActService  = "service" // service de l'hôte (PostgreSQL…) : le mettre à jour, ou le migrer s'il n'est plus maintenu
	ActKernel   = "kernel"  // noyau d'une machine : le mettre à jour puis redémarrer, ou redémarrer (voir kernel_actions.go)
	ActExpose   = "expose"  // base de données ou cache joignable d'Internet : la fermer (services_exposure.go)
)

// Action est un geste à faire et ce qu'il corrige.
type Action struct {
	scope     Scope // dossier et étiquette du plan d'où vient le geste (Scope)
	ID        string
	Kind      string
	Title     string
	Project   string // projet (ou machine) concerné
	Targets   []ActionTarget
	Ecosystem string
	Package   string   // dépendance directe : le paquet
	From, To  string   // dépendance directe : version installée → version qui corrige tout ; image : tag actuel → plus récent connu
	Via       []string // dépendances indirectes : dépendances directes qui les tirent (les plus fréquentes)
	// Packages : dépendances indirectes, les paquets à monter et la version qui corrige toutes
	// leurs failles, les plus pressants d'abord (exploités, puis priorité, puis nombre de failles).
	Packages []ActionPackage
	Vulns    []string // failles corrigées (identifiants, au plus 30)
	Fixes    int      // failles distinctes corrigées
	// Relevant : parmi elles, celles qui vous concernent (pertinentes sur au moins une cible).
	// Zéro : le geste ne corrige que des failles probablement hors d'atteinte, c'est de l'entretien.
	Relevant     int
	Before       int      // failles distinctes sur ces cibles aujourd'hui
	After        int      // après le geste
	UpTo         bool     // image d'un éditeur : « jusqu'à », selon ce que la nouvelle version embarque
	OnLatest     bool     // image : celle qui tourne est déjà la dernière version connue, les failles restantes sont dans l'image elle-même
	VersionCheck string   // image ou chart : CheckNewer, CheckLatest ou CheckUnknown (vide pour les autres gestes)
	Exploited    int      // failles corrigées exploitées en vrai (KEV)
	Urgent       bool     // corrige une faille pertinente urgente ou exploitée
	Priority     int      // plus haute priorité corrigée
	Steps        []string // comment faire, dans l'ordre
	// Notes : parmi les étapes, les remarques générales (pourquoi, à quoi s'attendre), les mêmes mot
	// pour mot d'un geste à l'autre : une page qui en montre plusieurs peut les dire une fois.
	Notes []string
	// Wait : les gestes à faire avant celui-ci (Elasticsearch avant Kibana, voir linkedStacks) ;
	// waits : l'un d'eux n'est pas encore prêt.
	Wait    []string
	waits   bool
	Command string // commande à lancer, s'il y en a une
	// Verify : la commande qui vérifie après coup que le geste a pris (adresse d'écoute,
	// version) ; vide quand il n'y en a pas de sûre.
	Verify string
	// ToCheck : exposition à vérifier (ActExpose sur une machine sans adresse publique, rien de
	// déclaré) : pas urgent, sans commande, voir exposition.go.
	ToCheck bool
	Links   []ActionLink
	// Floating : image suivie par un tag flottant (latest, stable…), vérifiée par condensat : le
	// geste est de la retélécharger, pas de changer de version. Numbered : dernière version
	// numérotée publiée, pour information ("" : inconnue).
	Floating bool
	Numbered string
	// Pulled : l'image à jour est déjà sur la machine (le tag a été déplacé sur une image plus
	// récente, téléchargée), et les conteneurs du geste tournent encore sur l'ancienne : les
	// recréer suffit, sans rien retélécharger.
	Pulled bool
	// Image à tag numéroté dont la dernière version est dans une autre série (majeure, ou mineure
	// fixée par le tag) : Series est la série en cours (« 7.17 »), NextSeries la dernière version
	// toutes séries confondues (« 9.6.0 »), pour information ; To reste dans la série. SeriesChange :
	// la série en cours n'a rien de plus récent (ou Argonis ne le sait pas) : le seul geste est de
	// changer de série, à préparer à part, pas un geste facile ; To est alors vide.
	Series         string
	NextSeries     string
	SeriesChange   bool
	seriesUpToDate bool // la série en cours est vérifiablement à jour
	// LocalBuild : image construite sur la machine, qu'aucun registre ne publie (pas d'hôte, pas de
	// condensat de registre, introuvable) : le geste est de la reconstruire, sans version à monter.
	LocalBuild bool
	// Image : l'image visée par le geste, sans tag (vide pour les autres gestes). Les commandes la
	// reprennent d'ici, jamais du titre.
	Image         string
	NoRepo        bool           // aucun dépôt connecté à Argonis (dit une fois par la page : ActionPlan.NoRepo)
	DeclAmbiguous bool           // plusieurs déclarations possibles, aucune règle ne tranche
	Declared      []ActionDecl   // où la version est écrite dans vos dépôts d'infrastructure (GitOps)
	Deploy        *report.Deploy // déploiement de la première cible (partagé : ne pas modifier)
	// Places : les objets Kubernetes à changer (release Helm, HelmRelease, application Argo CD,
	// Kustomization, manifeste), un par objet, quand des cibles du geste sont des pods.
	Places  []ActionPlace
	Service *ActionService // geste d'un service de l'hôte (voir services_actions.go)
	Restart *ActionRestart // redémarrage nécessaire (ActRestart, et ce que le geste du noyau redémarre en plus)
	Auto    *ActionAuto    // hôte qui installe seul ses correctifs (voir autoupdate_actions.go)
	OS      *ActionOSEnd   // système en fin de support (ActOSEnd, voir os_eol_actions.go)
	Unread  *ActionUnread  // cibles jamais lues (ActUnread, voir unread_actions.go)
	Version *ActionVersion // version non déterminée (ActVersion, voir version_actions.go)
	// CoolifyResources : gestes d'image et de reconstruction, les ressources Coolify de leurs cibles, que
	// Coolify sait redéployer (voir redeploy.go).
	CoolifyResources []ActionCoolify

	// Decision : la décision prise sur le geste entier (voir action_decisions.go) ; nil sans
	// décision. Quand elle tient (Decided), le geste n'est plus urgent.
	Decision *ActionDecision
	// Projects : un geste qui en regroupe plusieurs (reconstructions sur la même image de base),
	// les projets qu'il touche, triés (vide sinon).
	Projects []string
	// Builds : gestes de reconstruction et de fin de support, les images que vous construisez, d'où
	// chacune est construite et le dossier qui la porte (voir image_builds.go).
	Builds []ActionBuild

	fixed map[string]bool // toutes les failles corrigées (Vulns n'en garde que trente)
	goBin string          // binaire Go livré par ce paquet npm (esbuild) : il se met à jour, ne se recompile pas
	// memberProjects : les projets (Action.Project) des gestes regroupés, pour le filtre par projet ;
	// merged : leurs identifiants.
	memberProjects []string
	merged         []string
	// distroTarget : geste d'une distribution, la version visée ; une décision prise dessus ne
	// vaut plus quand une version plus récente paraît (action_decisions.go).
	distroTarget string
	// onHosts : les machines (cibles hôtes) dont la fiche montre aussi ce geste sans en être
	// une cible : celles qui portent les composants d'une distribution Kubernetes (k3s, RKE2).
	onHosts []string
	unnamed bool // image sans nom ni tag (voir unnamedImage)
	// urgentBefore : le geste était urgent avant qu'une décision qui tient ne l'en retire.
	urgentBefore bool
	// kevs : ses failles exploitées en vrai ; urgentVulns : pertinentes et urgentes ;
	// exposedTargets : ses cibles exposées ; decidedVulns :
	// les failles qu'il corrigeait quand la décision qui tient a été prise (voir action_decisions.go).
	kevs, urgentVulns, exposedTargets, decidedVulns map[string]bool
}

// ActionPackage : un paquet qu'un geste de dépendances fait monter.
type ActionPackage struct {
	Name, From, To string // To : la plus haute version corrigée publiée, qui les corrige toutes
	// Where : le fichier d'où vient le paquet quand aucun manifeste ni lockfile ne le déclare
	// (archive .jar copiée dans l'image, dossier installé) : c'est lui qu'il faut remplacer. Vide sinon.
	Where     string
	Vulns     []string // ses failles corrigées, triées
	Exploited bool     // l'une d'elles est exploitée en vrai
	prio      int
}

// Upgrade : « log4j-core 2.14.1 → 2.25.4 ».
func (p ActionPackage) Upgrade() string {
	if p.To == "" {
		return p.Short() + " " + p.From
	}
	return p.Short() + " " + p.From + " → " + p.To
}

// Short : le nom du paquet sans son groupe Maven (« log4j-core » pour
// org.apache.logging.log4j:log4j-core), celui du fichier .jar ; le nom tel quel ailleurs.
func (p ActionPackage) Short() string {
	return p.Name[strings.LastIndexByte(p.Name, ':')+1:]
}

// Path : le fichier à remplacer, en chemin absolu (« /app/lib/log4j-core-2.14.1.jar ») ; vide
// quand un manifeste déclare le paquet.
func (p ActionPackage) Path() string {
	if p.Where == "" {
		return ""
	}
	return "/" + strings.TrimPrefix(p.Where, "/")
}

// Upgrades : « log4j-core 2.14.1 → 2.25.4 (dans /app/lib/log4j-core-2.14.1.jar), … et 4 autres » :
// les n premiers paquets du geste, avec le fichier à remplacer si where.
func (a *Action) Upgrades(n int, where bool) string { return Upgrades(a.Packages, n, where) }

// Upgrades : la même ligne pour une liste de paquets donnée (l'alerte met en tête ceux des
// failles nouvelles).
func Upgrades(ps []ActionPackage, n int, where bool) string {
	var b strings.Builder
	for i, p := range ps[:min(n, len(ps))] {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.Upgrade())
		if where && p.Where != "" {
			b.WriteString(" (dans " + p.Path() + ")")
		}
	}
	switch rest := len(ps) - n; {
	case rest == 1:
		b.WriteString(" et 1 autre")
	case rest > 1:
		b.WriteString(" et " + strconv.Itoa(rest) + " autres")
	}
	return b.String()
}

// Anchor fait d'un titre ou d'un identifiant de geste un identifiant d'ancre (lettres, chiffres,
// tirets) : le dashboard en marque chaque geste (/correctifs#…), les alertes y mènent.
func Anchor(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// Corrects dit si le geste corrige cette faille (partagé : ne pas modifier).
func (a *Action) Corrects(vuln string) bool { return a.fixed[vuln] }

// Merged : les identifiants des gestes fondus dans celui-ci (reconstructions sur la même image
// de base) ; le geste d'un constat (GestureKeys) peut être l'un d'eux.
func (a *Action) Merged() []string { return a.merged }

// Fixed : toutes les failles que le geste corrige, triées (Vulns n'en garde que trente).
func (a *Action) Fixed() []string { return slices.Sorted(maps.Keys(a.fixed)) }

// OnTarget dit si le geste s'applique à la cible id (elle, ou l'un des réplicas rassemblés).
func (a *Action) OnTarget(id string) bool {
	return slices.ContainsFunc(a.Targets, func(t ActionTarget) bool { return t.has(id) })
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
	// beyond : la dernière version connue quand elle est dans une autre série que Current (Latest est
	// alors celle de la série, si elle est connue) ; vide sinon.
	beyond string
}

// ActionPR : une demande de fusion qui modifie la ligne. State : open, draft, conflict, merged.
type ActionPR struct {
	Number         int
	URL, Title, To string
	State          string
	CI             string // success, failure, pending ou ""
	// Leap : l'ampleur de la montée (major, minor, patch ; "" : versions qui ne se comparent pas).
	// Prepare : majeure, ou vers une autre série de l'image : à préparer, jamais « à fusionner ».
	Leap    string
	Prepare bool
}

// ActionTarget est une cible touchée par une action.
type ActionTarget struct {
	ID, Name, Node string
	Cluster        string // cluster Kubernetes d'un pod ("" sinon)
	// Nodes : les nœuds où tourne cette charge de travail Kubernetes quand plusieurs nœuds en
	// rapportent chacun ses réplicas (voir WorkloadKey) ; ID et Node sont alors ceux de la
	// plus petite. nil : un seul nœud.
	Nodes []string
	ids   []string // les cibles rassemblées (filtre par cible)
}

// has dit si la cible id est celle-ci ou l'un des réplicas rassemblés avec elle.
func (t ActionTarget) has(id string) bool { return t.ID == id || slices.Contains(t.ids, id) }

// IDs : la cible et les réplicas rassemblés avec elle.
func (t ActionTarget) IDs() []string {
	if slices.Contains(t.ids, t.ID) {
		return slices.Clone(t.ids)
	}
	return append([]string{t.ID}, t.ids...)
}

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
	// WaitingNever : parmi les failles en attente, celles qui attendent sur un système en fin de
	// support : là, aucun correctif ne viendra (la règle des gestes, voir os_eol_actions.go).
	WaitingNever int
	// WaitingNeverPaid : l'un de ces systèmes a encore un support payant (ELTS) : « jamais »
	// s'entend hors de lui.
	WaitingNeverPaid bool
	// WaitingFollowed : parmi les failles en attente, celles qui attendent sur un système encore
	// suivi : un correctif peut venir, Argonis le dira. Une faille qui attend sur Debian 11 et
	// sur Debian 13 compte ici et dans WaitingNever.
	WaitingFollowed int
	// Kernels : le noyau de chaque machine dont le noyau a des failles, y compris quand il n'y a rien
	// à faire avant le prochain noyau de la distribution (ses failles sont alors en attente).
	Kernels []KernelState
	// NoRepo : aucun dépôt d'infrastructure connecté à Argonis. Les gestes ne le répètent pas : la
	// page le dit une fois (où la version est écrite, PR de Renovate).
	NoRepo bool
	// Decided : gestes sur lesquels une décision tient (en cours, reportés, risque accepté) : ni
	// urgents ni comptés dans ce qu'il y a à faire, listés à part.
	Decided int
}

// Todo compte les gestes à faire : tous, sauf ceux sur lesquels une décision tient.
func (p ActionPlan) Todo() int { return len(p.Actions) - p.Decided }

// Maintenance compte les gestes d'entretien (ils ne corrigent aucune faille qui vous concerne),
// sauf ceux sur lesquels une décision tient.
func (p ActionPlan) Maintenance() int { return p.Todo() - p.Useful() }

// Useful compte les gestes qui corrigent au moins une faille qui vous concerne ; les autres
// sont de l'entretien (ils ne corrigent que des failles probablement hors d'atteinte).
func (p ActionPlan) Useful() int {
	n := 0
	for i := range p.Actions {
		if p.Actions[i].Relevant > 0 && !p.Actions[i].Decided() {
			n++
		}
	}
	return n
}

// Actions calcule le plan d'action. projectFilter non vide restreint à un projet (ou une
// machine pour l'hôte) ; targetFilter à une cible.
func (s *Store) Actions(ctx context.Context, projectFilter, targetFilter string) (ActionPlan, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return ActionPlan{}, err
	}
	p, err := s.planOf(ctx, sn)
	if err != nil {
		return ActionPlan{}, err
	}
	if projectFilter == "" && targetFilter == "" {
		p.Actions = slices.Clone(p.Actions)
		return p, nil
	}
	return p.only(projectFilter, targetFilter), nil
}

// planOf : le plan d'un instantané, calculé une fois par génération : une requête annulée ne doit
// pas laisser son erreur aux suivantes.
func (s *Store) planOf(ctx context.Context, sn *snapshot) (ActionPlan, error) {
	sn.actionsOnce.Do(func() { sn.actions, sn.actionsErr = s.buildActions(context.WithoutCancel(ctx), sn) })
	if sn.actionsErr != nil {
		return ActionPlan{}, sn.actionsErr
	}
	return sn.actions, nil
}

// Scope : le dossier et l'étiquette du plan d'où vient le geste (vide : toute la flotte). Ce
// qui se lit à part du plan (revérifications) se lit dans ce périmètre.
func (a *Action) Scope() Scope { return a.scope }

// only : le plan restreint à un projet et à une cible ("" : sans restriction).
func (p ActionPlan) only(projectFilter, targetFilter string) ActionPlan {
	out := ActionPlan{NoRepo: p.NoRepo}
	for _, k := range p.Kernels {
		if (projectFilter == "" || k.Project == projectFilter) && (targetFilter == "" || k.TargetID == targetFilter) {
			out.Kernels = append(out.Kernels, k)
		}
	}
	for _, a := range p.Actions {
		if !a.within(projectFilter, targetFilter) {
			continue
		}
		out.Actions = append(out.Actions, a)
		if a.Urgent {
			out.Urgent++
		}
		if a.Decided() {
			out.Decided++
		}
	}
	return out
}

// within : le geste touche ce projet et cette cible ("" : sans restriction).
func (a *Action) within(projectFilter, targetFilter string) bool {
	if projectFilter != "" && a.Project != projectFilter && !slices.Contains(a.memberProjects, projectFilter) {
		return false
	}
	return targetFilter == "" || slices.Contains(a.onHosts, targetFilter) ||
		slices.ContainsFunc(a.Targets, func(t ActionTarget) bool { return t.has(targetFilter) })
}

type targetLinks struct {
	coolify, repo string
	resource      ActionCoolify  // ressource Coolify de la cible (UUID vide : aucune)
	backup        *CoolifyBackup // sauvegardes planifiées de cette ressource (base ; nil : non lues)
}

// bumpIndex : les mises à jour connues, par image (nom normalisé) et par chart Helm.
type bumpIndex struct {
	running  map[string]Bump       // conteneurs en cours : dernière version publiée
	declared map[string][]Bump     // images écrites dans un dépôt
	charts   map[string][]Bump     // charts Helm écrits dans un dépôt (nom court du chart)
	prs      map[string][]ActionPR // demandes de fusion par déclaration (id de Bump)
	verified map[string]string     // vérifications des versions de ce qui tourne (genre|nom|version → dernière), même « à jour »
	series   map[string]string     // image|nom|version → dernière version de la même série (ou elle-même : série à jour)
	missing  map[string]bool       // image|nom|tag que son registre ne connaît pas
	merged   []RepoPR              // PR fusionnées récemment, pour les rattacher à la version qui tourne
	hasRepos bool
	rules    []RepoMapRule // rattachement dépôt → cible choisi par l'utilisateur
	// repoKeys : les dépôts connectés (« hôte/chemin ») ; dockerfiles : les lignes FROM à monter
	// des Dockerfiles de vos dépôts (voir image_builds.go).
	repoKeys    map[string]bool
	dockerfiles []Bump
}

func (s *Store) actionLinks(ctx context.Context) (map[string]targetLinks, *bumpIndex, error) {
	links, err := s.targetLinks(ctx)
	if err != nil {
		return nil, nil, err
	}
	idx, err := s.bumpIndex(ctx)
	if err != nil {
		return nil, nil, err
	}
	return links, idx, nil
}

// targetLinks : pour chaque cible, sa page Coolify et l'adresse web de son dépôt.
func (s *Store) targetLinks(ctx context.Context) (map[string]targetLinks, error) {
	links := map[string]targetLinks{}
	err := s.each(ctx, `SELECT t.id, COALESCE(c.link, ''), COALESCE(NULLIF(c.git_repository, ''), t.coolify_git), COALESCE(c.git_branch, ''),
	COALESCE(c.uuid, ''), COALESCE(c.name, ''), COALESCE(c.kind, ''), COALESCE(c.backup, '')
FROM targets t LEFT JOIN coolify_resources c ON c.uuid = t.coolify_uuid AND t.coolify_uuid <> ''`, func(r *sql.Rows) error {
		var id, link, repo, branch, backup string
		var res ActionCoolify
		if err := r.Scan(&id, &link, &repo, &branch, &res.UUID, &res.Name, &res.Kind, &backup); err != nil {
			return err
		}
		// coolify_git vaut « dépôt branche @commit ».
		if f := strings.Fields(repo); len(f) > 0 {
			repo = f[0]
			if branch == "" && len(f) > 1 && !strings.HasPrefix(f[1], "@") {
				branch = f[1]
			}
		}
		links[id] = targetLinks{coolify: link, repo: RepoURL(repo, branch), resource: res, backup: parseCoolifyBackup(backup)}
		return nil
	})
	return links, err
}

// bumpIndex range les versions connues : ce qui tourne, ce que les dépôts déclarent, les
// charts, et les demandes de fusion de chaque déclaration.
func (s *Store) bumpIndex(ctx context.Context) (*bumpIndex, error) {
	idx := &bumpIndex{running: map[string]Bump{}, declared: map[string][]Bump{}, charts: map[string][]Bump{}, prs: map[string][]ActionPR{}}
	var err error
	if idx.verified, idx.series, idx.missing, err = s.latestVersionIndex(ctx); err != nil {
		return nil, err
	}
	if raw, err := s.Meta(ctx, MetaRepoMap); err == nil {
		idx.rules = ParseRepoMap(raw)
	}
	if n, _ := s.Meta(ctx, MetaRepoCount); n != "" && n != "0" {
		idx.hasRepos = true
	}
	if keys, _ := s.Meta(ctx, MetaRepoKeys); keys != "" {
		idx.repoKeys = map[string]bool{}
		for _, k := range strings.Split(keys, "\n") {
			idx.repoKeys[k] = true
		}
	}
	rprs, err := s.RepoPRs(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range rprs {
		if p.Merged {
			idx.merged = append(idx.merged, p)
		}
	}
	bs, err := s.Bumps(ctx, false)
	if err != nil {
		return nil, err
	}
	for _, b := range bs {
		if b.Latest != "" {
			idx.add(b, rprs)
		}
	}
	return idx, nil
}

// add range une version connue sous ce qui tourne (image sans dépôt), ce qu'un dépôt
// déclare (image), ou les charts.
func (idx *bumpIndex) add(b Bump, rprs []RepoPR) {
	if b.Repo != "" {
		idx.prs[b.ID] = prsFor(b, rprs)
	}
	switch {
	case b.Kind == "image" && b.Repo == "":
		idx.running[NormImage(b.Name)] = b
	case b.Kind == "image":
		k := NormImage(b.Name)
		idx.declared[k] = append(idx.declared[k], b)
		if dockerfileName(b.File) && b.Link != "" {
			idx.dockerfiles = append(idx.dockerfiles, b)
		}
	case b.Kind == "helm":
		k := chartKey(b.Name)
		idx.charts[k] = append(idx.charts[k], b)
	}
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
	vulns    map[string]bool // faille corrigée → pertinente sur au moins une cible
	targets  map[string]bool
	replicas map[string]int // charge de travail Kubernetes → sa cible dans a.Targets
	via      map[string]int
	fixes    []string // versions corrigées vues (dépendance directe)
	ecos     map[string]bool
	pkgs     map[string]bool
	managers map[string]bool
	// deps : geste de dépendances indirectes, ses paquets (nom et version installée) ; manifest :
	// l'un d'eux est déclaré par un manifeste ou un lockfile vu, qu'on peut rafraîchir.
	deps     map[depKey]*depPkg
	manifest bool
	// reboot : une cible de l'action attend un redémarrage (noyau plus récent installé, pas démarré).
	reboot  bool
	restart *ActionRestart // machine ou services à redémarrer (voir restart_actions.go)
	svc     *HostService   // geste d'un service de l'hôte
	dist    *distroAcc     // geste de k3s ou RKE2 : les composants qu'il corrige (bundled_actions.go)
	exp     *exposure      // geste d'une base ouverte sur Internet (hôte ou conteneur)
	backup  *backupGap     // geste d'une base de Coolify sans sauvegarde (services_backup.go)
	// moved / stayed : conteneurs d'un geste d'image dont le tag a été déplacé sur une image déjà
	// téléchargée, ou non ; movedDB : parmi les premiers, les bases de données.
	moved, stayed, movedDB int
	// base : reconstruction, ses paquets système vulnérables (« éco|paquet|version ») ; scope : le
	// nom de son projet (voir rebuild_groups.go).
	base  map[string]bool
	scope string
	// users : cibles sans dépôt qui utilisent l'image construite sur place par le dépôt de l'action.
	users []string
	kev   []string // failles exploitées en vrai corrigées (noyau : nommées dans les étapes)
	// builds : gestes de reconstruction et de fin de support, vos images par nom (image_builds.go).
	builds map[string]*ActionBuild
	// placeKeys : clés des objets de a.Places, dans le même ordre ; elsewhere : une cible du
	// geste n'est pas dans Kubernetes.
	placeKeys []string
	elsewhere bool
	// hostPVs : pour le geste d'un hôte, ses failles corrigeables (mises à jour automatiques).
	hostPVs []hostPV
	// kevs : failles exploitées en vrai ; exposed : cibles exposées. Créées au premier besoin ; une
	// décision sur le geste tombe si l'une d'elles est nouvelle (voir action_decisions.go). urgent :
	// failles pertinentes et urgentes.
	kevs, urgent, exposed map[string]bool

	// cover : geste d'un cluster dont des nœuds n'ont pas d'Argonis (kube_coverage_actions.go).
	cover *UncoveredCluster
	// others : pour le geste de k3s d'un cluster, ses nœuds qui n'envoient pas d'inventaire, avec la
	// version que leur donne la liste des nœuds (k3sClusterNodes).
	others []clusterNode
}

// serviceGestures : les gestes qui ne viennent d'aucune faille (bases à fermer à Internet,
// protéger, sauvegarder ; cibles jamais lues), posés avant que les constats ne soient rangés.
func serviceGestures(sn *snapshot, links map[string]targetLinks, now time.Time) map[string]*actAcc {
	acc := map[string]*actAcc{}
	exposeActions(acc, sn)
	hardenActions(acc, sn)
	backupActions(acc, sn, links, now)
	unreadActions(acc, sn)
	return acc
}

func (s *Store) buildActions(ctx context.Context, sn *snapshot) (ActionPlan, error) {
	links, bumps, err := s.actionLinks(ctx)
	if err != nil {
		return ActionPlan{}, err
	}
	hostCmds := s.HostCommands(ctx)
	autos, err := s.loadAutoUpdates(ctx)
	if err != nil {
		return ActionPlan{}, err
	}
	now := time.Now()
	decisions, err := s.actionDecisions(ctx)
	if err != nil {
		return ActionPlan{}, err
	}
	acc := serviceGestures(sn, links, now)
	versions, err := s.coverageActions(ctx, sn, acc)
	if err != nil {
		return ActionPlan{}, err
	}
	c := newPlanCounts()
	kern := newKernelAcc()
	s.gather(sn, acc, c, kern, links, bumps)
	arrangeGestures(acc, sn, versions)
	distroTargets(acc, c, s.distroChannels(ctx), now)
	never := regroupBases(acc, c, sn, links, now)
	c.dropOnLatest(acc)
	c.settle()
	plan := ActionPlan{
		Open: len(c.open), Fixable: len(c.fixable), Waiting: len(c.waiting), WaitingExploited: len(c.waitingKEV),
		NoRepo: !bumps.hasRepos, Kernels: withLivepatch(kern.list(acc), sn.targets), WaitingNever: c.countWaiting(never), WaitingNeverPaid: c.paidAmong(never),
		WaitingFollowed: c.countFollowed(never),
	}
	for _, x := range acc {
		a := x.finish(c.scopeVulns, bumps)
		a.scope = sn.scope
		a.Steps, a.Command = stepsOf(&a, x, hostCmds, now)
		s.autoUpdateAction(ctx, &a, x, autos, now)
		a.Notes = notesIn(a.Steps)
		headline(&a)
		if decide(&a, x, decisions, now) {
			plan.Decided++
		}
		plan.Actions = append(plan.Actions, a)
		if a.Urgent {
			plan.Urgent++
		}
	}
	if err := s.argonisActions(ctx, sn, &plan, decisions, now); err != nil {
		return ActionPlan{}, err
	}
	sortPlan(&plan)
	return plan, nil
}

// sortPlan range le plan (actionOrder), puis le passe aux tests qui le vérifient (planChecked).
func sortPlan(p *ActionPlan) {
	slices.SortFunc(p.Actions, actionOrder)
	linkStacks(p.Actions)
	if planChecked != nil {
		planChecked(p)
	}
}

// planChecked : les tests du paquet y vérifient chaque plan calculé, toutes les commandes qu'il
// propose comprises (commands_test.go : rien de propre à bash, pour fish) ; nil en production.
var planChecked func(*ActionPlan)

// arrangeGestures : après les constats, les gestes qui n'en viennent pas (services, redémarrages),
// les titres, et les nœuds sans Argonis du geste de k3s (versions : clusterVersions).
func arrangeGestures(acc map[string]*actAcc, sn *snapshot, versions map[string]map[string]string) {
	serviceOnlyActions(acc, sn)
	restartActions(acc, sn)
	pulledImages(acc)
	unnamedTitles(acc)
	k3sClusterNodes(acc, versions)
}

// actionOrder range le plan. Un geste décidé passe après les autres ; un geste qui ne corrige
// que du bruit, après tous ceux qui corrigent une faille qui vous concerne. Parmi les urgents,
// une base ouverte sur Internet puis une base en fin de support d'abord : elles se font prendre
// sans faille connue. L'identifiant départage en dernier : deux gestes de même titre (réunis
// sur une ligne du dashboard) gardent le même ordre d'un processus à l'autre, et la ligne son
// ancre et son premier geste.
func actionOrder(p, q Action) int {
	return cmp.Or(boolCmp(p.Decided(), q.Decided()), boolCmp(q.Urgent, p.Urgent), cmp.Compare(headRank(&q), headRank(&p)), cmp.Compare(q.Exploited, p.Exploited), boolCmp(q.Relevant > 0, p.Relevant > 0), cmp.Compare(q.Priority, p.Priority),
		cmp.Compare(q.Fixes, p.Fixes), cmp.Compare(p.Title, q.Title), cmp.Compare(p.ID, q.ID))
}

// stepsOf donne les étapes et la commande d'un geste, instantané de l'instance compris.
func stepsOf(a *Action, x *actAcc, hostCmds map[string]string, now time.Time) ([]string, string) {
	steps, cmd := howTo(a, x, hostCmds)
	return guestSnapshot(a, steps, cmd, now)
}

// planCounts compte les failles distinctes du plan : ouvertes, corrigeables (et par quels
// gestes), en attente d'un correctif.
type planCounts struct {
	scopeVulns                                  map[string]map[string]bool // cible → failles distinctes ouvertes
	open, fixable, waiting, waitingKEV, kevVuln map[string]bool
	followed                                    map[string]bool            // failles vues sur un système encore suivi (os_eol_actions.go)
	by                                          map[string]map[string]bool // faille corrigeable → gestes qui la corrigent
}

// gather range chaque constat ouvert sous son geste, et le compte (une notice de correctif à chaud
// n'en a pas : le noyau corrigé vient de la distribution, voir advisories.go).
func (s *Store) gather(sn *snapshot, acc map[string]*actAcc, c *planCounts, kern *kernelAcc, links map[string]targetLinks, bumps *bumpIndex) {
	now := time.Now()
	for i := range sn.findings {
		f := &sn.findings[i]
		if dismissedAt(f, now) || f.Relevance == relevance.Unused || liveNotice(f.VulnID) || unknownVersion(acc, f) {
			continue
		}
		if isKernelFinding(f) {
			kern.add(f)
		}
		if f.Fixed == "" {
			c.waits(f)
			if f.Relevance == relevance.Relevant && f.KEV && f.Exposed {
				s.addAction(acc, sn.mitigateKeyOf(f), f, links, bumps)
			}
			continue
		}
		ak, h := actionKeyOf(sn, f)
		c.fixableBy(f, ak)
		s.addAction(acc, ak, f, links, bumps)
		acc[ak].attach(h, f)
	}
}

func newPlanCounts() *planCounts {
	return &planCounts{
		scopeVulns: map[string]map[string]bool{}, by: map[string]map[string]bool{},
		open: map[string]bool{}, fixable: map[string]bool{}, waiting: map[string]bool{}, waitingKEV: map[string]bool{}, kevVuln: map[string]bool{},
		followed: map[string]bool{},
	}
}

// see compte une faille ouverte sur sa cible.
func (c *planCounts) see(f *Finding) {
	c.open[f.VulnID] = true
	if c.scopeVulns[f.TargetID] == nil {
		c.scopeVulns[f.TargetID] = map[string]bool{}
	}
	c.scopeVulns[f.TargetID][f.VulnID] = true
}

// waits compte une faille sans correctif publié.
func (c *planCounts) waits(f *Finding) {
	c.see(f)
	c.waiting[f.VulnID] = true
	if f.KEV {
		c.waitingKEV[f.VulnID] = true
	}
}

// fixableBy compte une faille corrigeable, et le geste ak qui la corrige.
func (c *planCounts) fixableBy(f *Finding, ak string) {
	c.see(f)
	key := f.VulnID
	c.fixable[key] = true
	if c.by[key] == nil {
		c.by[key] = map[string]bool{}
	}
	c.by[key][ak] = true
	c.kevVuln[key] = c.kevVuln[key] || f.KEV
}

// dropOnLatest : une image déjà à la dernière version publiée n'a plus de geste : le correctif
// existe en amont (Debian…) mais l'éditeur ne l'a pas encore livré. L'action quitte la liste.
func (c *planCounts) dropOnLatest(acc map[string]*actAcc) {
	for k, x := range acc {
		if !x.a.OnLatest {
			continue
		}
		for v := range x.vulns {
			delete(c.by[v], k)
		}
		delete(acc, k)
	}
}

// settle : une faille qu'aucun geste ne corrige plus est « en attente », comme celles sans
// correctif ; une faille que d'autres gestes corrigent reste à faire.
func (c *planCounts) settle() {
	for v, by := range c.by {
		if len(by) == 0 {
			delete(c.fixable, v)
			c.waiting[v] = true
			if c.kevVuln[v] {
				c.waitingKEV[v] = true
			}
		}
	}
	for k := range c.fixable {
		delete(c.waiting, k)
		delete(c.waitingKEV, k)
	}
}

// finish complète l'action : failles avant et après, les trente premières, cibles triées,
// version visée d'une dépendance directe, dépendances directes qui amènent les indirectes.
func (x *actAcc) finish(scopeVulns map[string]map[string]bool, idx *bumpIndex) Action {
	a := x.a
	x.finishBuilds(&a, idx)
	before := map[string]bool{}
	for t := range x.targets {
		for v := range scopeVulns[t] {
			before[v] = true
		}
	}
	a.Before, a.Fixes = len(before), len(x.vulns)
	a.fixed, a.kevs, a.urgentVulns, a.exposedTargets = x.vulns, x.kevs, x.urgent, x.exposed
	a.After = max(a.Before-a.Fixes, 0)
	for v := range x.vulns {
		a.Vulns = append(a.Vulns, v)
	}
	slices.Sort(a.Vulns)
	if len(a.Vulns) > 30 {
		a.Vulns = a.Vulns[:30]
	}
	slices.SortFunc(a.Targets, func(p, q ActionTarget) int { return cmp.Or(cmp.Compare(p.Name, q.Name), cmp.Compare(p.ID, q.ID)) })
	switch {
	case a.goBin != "":
		// Les versions corrigées sont celles de Go, pas du paquet npm : pas de « → ».
		a.Title = "Mettre à jour " + a.goBin + " (binaire Go précompilé, livré par npm)"
	case a.Kind == ActDep:
		a.To = highestVersion(x.fixes, a.Ecosystem)
		a.Title = "Mettre à jour " + a.Package + " " + a.From + " → " + a.To
		if a.Package == goStdlib && a.Ecosystem == ecoGo {
			a.From = ""
			a.Title = "Recompiler avec Go " + strings.TrimPrefix(a.To, "v") + " ou plus récent"
		}
	}
	if a.Kind == ActDeps {
		a.Via = topVia(x.via, 5)
		a.Packages = x.depPackages(a.Ecosystem)
	}
	return a
}

type depKey struct{ name, version string }

// depPkg : un paquet d'un geste de dépendances, pendant le rangement des constats.
type depPkg struct {
	where string
	fixes []string
	vulns []string
	kev   bool
	prio  int
}

// addDep compte le constat sous son paquet (geste de dépendances indirectes).
func (x *actAcc) addDep(f *Finding) {
	declared := f.Dep != "" || compiled(f.Ecosystem) || slices.ContainsFunc(f.Locations, lockfile)
	x.manifest = x.manifest || declared
	if x.deps == nil {
		x.deps = map[depKey]*depPkg{}
	}
	k := depKey{f.Package, f.Version}
	p := x.deps[k]
	if p == nil {
		p = &depPkg{}
		x.deps[k] = p
	}
	if !declared && p.where == "" && len(f.Locations) > 0 {
		p.where = f.Locations[0]
	}
	if !slices.Contains(p.vulns, f.VulnID) {
		p.vulns = append(p.vulns, f.VulnID)
	}
	p.kev = p.kev || f.KEV
	p.prio = max(p.prio, f.Priority)
	p.fixes = appendFixes(p.fixes, f.Fixed)
}

// depPackages : les paquets du geste, les plus pressants d'abord.
func (x *actAcc) depPackages(eco string) []ActionPackage {
	out := make([]ActionPackage, 0, len(x.deps))
	for k, p := range x.deps {
		slices.Sort(p.vulns)
		out = append(out, ActionPackage{Name: k.name, From: k.version, To: highestVersion(p.fixes, eco), Where: p.where, Vulns: p.vulns, Exploited: p.kev, prio: p.prio})
	}
	slices.SortFunc(out, func(p, q ActionPackage) int {
		return cmp.Or(boolCmp(q.Exploited, p.Exploited), cmp.Compare(q.prio, p.prio), cmp.Compare(len(q.Vulns), len(p.Vulns)),
			cmp.Compare(p.Name, q.Name), cmp.Compare(p.From, q.From))
	})
	return out
}

// compiled : écosystème dont les paquets sont lus dans un binaire ou un artefact de build (Go,
// Rust par cargo-auditable, .NET par *.deps.json) : ils y ont été compilés depuis le go.mod, le
// Cargo.lock ou le projet .NET qui construit l'image, jamais copiés ; c'est lui qui se rafraîchit.
func compiled(eco string) bool { return eco == ecoGo || eco == ecoCrates || eco == ecoNuGet }

// lockfile dit si un emplacement est un manifeste ou un lockfile de projet, qu'on peut rafraîchir.
func lockfile(loc string) bool {
	b := loc[strings.LastIndexByte(loc, '/')+1:]
	switch b {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "package.json",
		"Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "pyproject.toml",
		"go.mod", "go.sum", "Cargo.lock", "Cargo.toml", "composer.lock", "composer.json", "Gemfile.lock", "gems.locked",
		"pom.xml", "gradle.lockfile", "packages.lock.json", "packages.config", "mix.lock", "pubspec.lock", "renv.lock", "Package.resolved":
		return !strings.Contains(loc, "node_modules/")
	}
	return strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt") ||
		strings.HasSuffix(b, ".gradle") || strings.HasSuffix(b, ".gradle.kts") || strings.HasSuffix(b, ".csproj")
}

// topVia : les n dépendances directes qui amènent le plus de paquets vulnérables.
func topVia(via map[string]int, n int) []string {
	keys := slices.Collect(maps.Keys(via))
	slices.SortFunc(keys, func(p, q string) int { return cmp.Or(cmp.Compare(via[q], via[p]), cmp.Compare(p, q)) })
	return keys[:min(len(keys), n)]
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
	// Un pod se corrige pour tout son cluster : chaque nœud qui en porte un réplica tire la
	// même image, un seul geste la reconstruit.
	where := f.Node
	if c := ClusterOf(f.Deploy); c != "" {
		where = "k8s:" + c
	}
	// Deux applications construites depuis le même dépôt (ex. production et préproduction
	// d'une même image) se corrigent par le même geste.
	if r := gitRepo(f); f.Kind == KindContainer && r != "" {
		return where + "|git:" + strings.ToLower(r)
	}
	if f.Kind == KindContainer && f.Image != "" {
		return where + "|" + imageKey(f.Image)
	}
	return f.TargetID
}

func mitigateKey(f *Finding) string { return ActMitigate + "|" + f.TargetID }

func actionKey(f *Finding) string {
	switch {
	case isKernelFinding(f):
		return kernelKey(f)
	case f.Kind != KindContainer:
		if isOSPackage(f) {
			return ActHost + "|" + f.TargetID
		}
	case f.Origin == OriginUsed:
		// Image construite sur place par un dépôt voisin : rangée sous ce dépôt (scopeOf), pas ici.
		// Logiciel tiers installé par un chart Helm : c'est le chart qui se met à jour (il
		// choisit l'image), pas l'image seule.
		if f.Deploy != nil && f.Deploy.Chart != "" {
			return ActImage + "|chart:" + chartKey(f.Deploy.Chart)
		}
		if f.TagMoved {
			// Image à jour déjà sur la machine : un autre geste (recréer) que celui des conteneurs
			// de la même image qui sont à jour ou qu'il faut retélécharger.
			return ActImage + "|" + imageKey(f.Image) + "|moved"
		}
		return ActImage + "|" + imageKey(f.Image)
	case isOSPackage(f):
		return ActRebuild + "|" + scopeOf(f)
	}
	if tool, ok := relevance.NodeModulesTool(f.Locations); ok && f.Ecosystem == ecoGo {
		// Binaire Go précompilé livré par un paquet npm (esbuild) : le projet ne le compile
		// pas, il le reçoit en mettant ce paquet à jour.
		return ActDep + "|" + scopeOf(f) + "|npm-bin|" + tool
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

func (*Store) addAction(acc map[string]*actAcc, key string, f *Finding, links map[string]targetLinks, bumps *bumpIndex) {
	x := acc[key]
	if x == nil {
		x = newAction(key, f, bumps)
		acc[key] = x
	} else if x.a.Floating {
		x.a.mergeFloating(f, bumps)
	}
	if x.a.Kind == ActImage && !x.targets[f.TargetID] {
		x.countMoved(f)
	}
	x.addTarget(f, links)
	x.add(f)
}

// newAction crée l'action de la clé key, décrite à partir de son premier constat.
func newAction(key string, f *Finding, bumps *bumpIndex) *actAcc {
	kind, _, _ := strings.Cut(key, "|")
	x := &actAcc{
		a:     Action{ID: key, Kind: kind, Project: projectOf(f), Ecosystem: f.Ecosystem},
		vulns: map[string]bool{}, targets: map[string]bool{}, replicas: map[string]int{}, via: map[string]int{}, ecos: map[string]bool{}, pkgs: map[string]bool{}, managers: map[string]bool{},
	}
	a := &x.a
	img, _ := imageName(f.Image)
	switch kind {
	case ActHost:
		a.Title = "Mettre à jour les paquets système " + de(f.TargetName)
	case ActKernel:
		a.Title = "Mettre à jour le noyau " + de(f.TargetName) + " puis redémarrer"
	case ActImage:
		a.UpTo = true
		if d := f.Deploy; d != nil && d.Chart != "" && strings.Contains(key, "|chart:") {
			a.chartUpdate(f, bumps)
		} else {
			a.imageUpdate(f, bumps)
		}
	case ActRebuild:
		a.Title = "Reconstruire l'image " + de(displayScope(f)) + " sur une base à jour"
	case ActDep:
		a.depOf(f)
	case ActDeps:
		a.Title = depsTitle(f)
	case ActMitigate:
		a.Title = "Réduire l'exposition " + de(displayTarget(f)) + " en attendant un correctif"
	}
	a.Deploy = f.Deploy
	if kind == ActRebuild || kind == ActDep || kind == ActDeps {
		a.ownImage(f, img, bumps)
	}
	return x
}

// depOf : la dépendance du geste. Un binaire Go livré par un paquet npm (esbuild) se rattache
// à ce paquet : c'est lui qui se met à jour.
func (a *Action) depOf(f *Finding) {
	a.Package, a.From = f.Package, f.Version
	if tool, ok := relevance.NodeModulesTool(f.Locations); ok && f.Ecosystem == ecoGo {
		a.Package, a.From, a.Ecosystem, a.goBin = tool, "", ecoNpm, tool
	}
}

// depsTitle : « Mettre à jour les dépendances npm (indirectes) de … ».
func depsTitle(f *Finding) string {
	if f.Dep == "" {
		return "Mettre à jour les dépendances " + ecoLabel(f.Ecosystem) + " " + de(displayScope(f))
	}
	return "Mettre à jour les dépendances " + ecoLabel(f.Ecosystem) + " indirectes " + de(displayScope(f))
}

// de : « de node1 », mais « d'app » : l'élision devant une voyelle.
func de(name string) string {
	if r, _ := utf8.DecodeRuneInString(name); strings.ContainsRune("aeiouyàâäéèêëîïôöùûüAEIOUYÀÂÉÈÊÎÔÛ", r) {
		return "d'" + name
	}
	return "de " + name
}

// ownImage : votre image est écrite dans un dépôt GitOps : après reconstruction, y monter le tag.
func (a *Action) ownImage(f *Finding, img string, bumps *bumpIndex) {
	if f.Kind != KindContainer || f.Image == "" {
		return
	}
	ms, amb := declaredFor(f, bumps.declared[NormImage(img)], bumps.rules)
	for _, b := range ms {
		a.Declared = append(a.Declared, bumps.declOf(b))
	}
	a.DeclAmbiguous = amb
}

// chartUpdate : logiciel tiers installé par un chart Helm, qui se met à jour par le chart.
func (a *Action) chartUpdate(f *Finding, bumps *bumpIndex) {
	d := f.Deploy
	img, tag := imageName(f.Image)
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
	a.linkNotes(notesOf(Bump{}, ms))
}

// imageUpdate : logiciel tiers utilisé tel quel, qui se met à jour par une image plus récente.
func (a *Action) imageUpdate(f *Finding, bumps *bumpIndex) {
	if isImageID(f.Image) {
		a.unnamedImage(f)
		return
	}
	img, tag := imageName(f.Image)
	a.Title = "Mettre à jour l'image " + img
	a.Image, a.From = img, tag
	if b, ok := bumps.running[NormImage(img)]; ok {
		a.To = b.Latest
	} else {
		a.useVerified(bumps.verified["image|"+NormImage(img)+"|"+tag])
	}
	ms, amb := declaredFor(f, bumps.declared[NormImage(img)], bumps.rules)
	a.addDeclared(bumps, ms, amb)
	a.addMerged(bumps, f, img, tag)
	a.NoRepo = !bumps.hasRepos
	switch {
	case len(a.Declared) > 0:
	case bumps.unpublished(f, img, tag):
		a.localBuild(img, tag)
		return
	case IsFloatingTag(tag) || bumps.floatsInSeries(img, tag, f.ImageDigest):
		a.floatingUpdate(f, img, tag, bumps)
		return
	}
	a.markOnLatest()
	defer func() { a.linkNotes(notesOf(bumps.running[NormImage(img)], ms)) }()
	// La vérification des versions a pu passer avant que l'image ne soit montée : sa
	// « dernière version » est alors celle qui tourne déjà, voire plus ancienne.
	if !newerVersion(a.To, a.From) {
		a.To = ""
	}
	if !a.declaredAhead() {
		a.stayInSeries(img, a.inSeries(bumps.series["image|"+NormImage(img)+"|"+tag]))
		a.keepDeclared()
	}
	a.setVersionCheck()
}

// unpublished : l'image du constat ne vient d'aucun registre : pas d'hôte dans son nom, pas de
// condensat de registre, et son registre ne la connaît pas.
func (idx *bumpIndex) unpublished(f *Finding, img, tag string) bool {
	return localImage(f.Kind, f.Image, f.ImageDigest) && idx.missing["image|"+NormImage(img)+"|"+tag]
}

// floatsInSeries : le tag numéroté ne fixe que le début d'une version (« mariadb:11 », « redis:7.2 »)
// et suit la dernière de sa série : la vérification des versions l'a alors comparé par condensat.
func (idx *bumpIndex) floatsInSeries(img, tag, digest string) bool {
	if digest == "" || IsFloatingTag(tag) {
		return false
	}
	_, ok := idx.verified["image|"+NormImage(img)+"|"+FloatingRef(tag, digest)]
	return ok
}

// localBuild : image construite sur la machine, qu'aucun registre ne publie. Aucune version n'est
// à chercher : le geste est de la reconstruire sur une base à jour.
func (a *Action) localBuild(img, tag string) {
	a.LocalBuild = true
	a.To = ""
	a.Title = "Reconstruire l'image locale " + img + ":" + orLatest(tag)
	a.VersionCheck = CheckUnknown
}

// stayInSeries : la montée proposée reste dans la série de la version en cours (même majeure, même
// mineure si le tag en fixe une) : sauter deux versions majeures n'est pas un geste qu'on fait un
// soir. La dernière version toutes séries confondues reste dite, pour information (NextSeries).
// series : la dernière version de la série selon la vérification des versions ("" : inconnue).
func (a *Action) stayInSeries(img, series string) {
	fv, ok1 := bump.ParseVersion(a.From)
	tv, ok2 := bump.ParseVersion(a.To)
	if a.To == "" || a.OnLatest || !ok1 || !ok2 || bump.SameSeries(fv, tv) {
		return
	}
	a.Series, a.NextSeries = bump.Series(fv), a.To
	if sv, ok := bump.ParseVersion(series); ok && bump.SameSeries(fv, sv) && newerVersion(series, a.From) {
		a.To = series
		return
	}
	a.To, a.SeriesChange = "", true
	a.seriesUpToDate = sameVersion(series, a.From)
	a.Title = "Préparer le changement de série de l'image " + img
}

// floatingUpdate : image suivie par un tag flottant, que rien ne déclare dans un dépôt. Il n'y a
// pas de version à monter : soit le tag désigne encore l'image qui tourne (rien à faire, le reste
// attend l'éditeur), soit il en désigne une plus récente (la retélécharger), soit on ne sait pas.
func (a *Action) floatingUpdate(f *Finding, img, tag string, bumps *bumpIndex) {
	tag = orLatest(tag)
	a.Floating, a.Numbered, a.To = true, a.To, ""
	// Tag numéroté qui suit sa série (« 11 ») : la dernière version publiée est une autre série.
	if fv, ok := bump.ParseVersion(tag); ok {
		if nv, ok := bump.ParseVersion(a.Numbered); ok && newerVersion(a.Numbered, tag) && !bump.SameSeries(fv, nv) {
			a.Series, a.NextSeries = bump.Series(fv), a.Numbered
		}
	}
	a.Title = "Retélécharger l'image " + img + ":" + tag
	a.VersionCheck = floatingCheck(f, img, tag, bumps)
	a.OnLatest = a.VersionCheck == CheckLatest
}

// floatingCheck compare l'image qui tourne sur la cible du constat à celle que le registre sert
// sous son tag flottant.
func floatingCheck(f *Finding, img, tag string, bumps *bumpIndex) string {
	cur := FloatingRef(tag, f.ImageDigest)
	switch latest, ok := bumps.verified["image|"+NormImage(img)+"|"+cur]; {
	case f.ImageDigest == "" || !ok:
		return CheckUnknown
	case latest == cur:
		return CheckLatest
	}
	return CheckNewer
}

// mergeFloating tient compte d'une autre cible de la même image : le geste garde le pire
// verdict (à retélécharger, puis inconnu, puis à jour). L'image n'est dite à jour que si elle
// l'est sur toutes ses cibles ; une seule en retard suffit à garder le geste.
func (a *Action) mergeFloating(f *Finding, bumps *bumpIndex) {
	img, tag := imageName(f.Image)
	rank := map[string]int{CheckLatest: 0, CheckUnknown: 1, CheckNewer: 2}
	if c := floatingCheck(f, img, orLatest(tag), bumps); rank[c] > rank[a.VersionCheck] {
		a.VersionCheck = c
	}
	a.OnLatest = a.VersionCheck == CheckLatest
}

// addTarget ajoute la cible du constat, une fois, avec ses liens (Coolify, dépôt).
// addReplica range f sous la cible de sa charge de travail Kubernetes si un autre nœud l'a
// déjà apportée, et dit s'il l'a fait. La plus petite cible la représente, comme à l'écran.
func (x *actAcc) addReplica(f *Finding) bool {
	k := WorkloadKey(f.Deploy, f.Image, f.ImageDigest)
	if k == "" {
		return false
	}
	i, ok := x.replicas[k]
	if !ok {
		x.replicas[k] = len(x.a.Targets) // la cible que addTarget ajoute juste après
		return false
	}
	t := &x.a.Targets[i]
	if len(t.ids) == 0 {
		t.ids, t.Nodes = []string{t.ID}, []string{t.Node}
	}
	t.ids, t.Nodes = append(t.ids, f.TargetID), append(t.Nodes, f.Node)
	slices.Sort(t.Nodes)
	t.Nodes = slices.Compact(t.Nodes)
	if f.TargetID < t.ID {
		t.ID, t.Node = f.TargetID, f.Node
	}
	return true
}

func (x *actAcc) addTarget(f *Finding, links map[string]targetLinks) {
	a := &x.a
	if x.targets[f.TargetID] {
		return
	}
	x.targets[f.TargetID] = true
	x.addBuild(f)
	x.addPlace(f)
	if x.addReplica(f) {
		return // même charge de travail qu'une cible déjà là, sur un autre nœud
	}
	a.Targets = append(a.Targets, ActionTarget{ID: f.TargetID, Name: displayTarget(f), Node: f.Node, Cluster: ClusterOf(f.Deploy)})
	if f.BuiltFrom != "" && f.CoolifyGit == "" {
		x.users = append(x.users, displayTarget(f))
	}
	l := links[f.TargetID]
	if l.coolify != "" && !hasLink(a.Links, l.coolify) {
		a.Links = append(a.Links, ActionLink{Label: "Coolify : " + displayTarget(f), URL: l.coolify})
	}
	if l.repo != "" && a.Kind != ActImage && !hasLink(a.Links, l.repo) {
		a.Links = append(a.Links, ActionLink{Label: "Dépôt " + de(displayTarget(f)), URL: l.repo})
	}
	// Seules les ressources que le Coolify relié a listées : leur UUID est le sien.
	if l.resource.UUID != "" && Redeployable(a.Kind) && !slices.ContainsFunc(a.CoolifyResources, func(c ActionCoolify) bool { return c.UUID == l.resource.UUID }) {
		a.CoolifyResources = append(a.CoolifyResources, l.resource)
	}
}

// add compte le constat dans l'action : faille, urgence, priorité, versions corrigées,
// paquets et gestionnaires concernés.
func (x *actAcc) add(f *Finding) {
	a := &x.a
	x.count(f)
	if f.Relevance == relevance.Relevant && (f.KEV || f.Priority >= 70) {
		a.Urgent = true
	}
	x.notePressure(f)
	if f.Relevance == relevance.Relevant || a.Kind == ActImage {
		a.Priority = max(a.Priority, f.Priority)
	}
	x.fixes = appendFixes(x.fixes, f.Fixed)
	if a.Kind == ActDeps {
		x.addDep(f)
	}
	for _, v := range f.Via {
		x.via[v]++
	}
	x.ecos[f.Ecosystem] = true
	x.pkgs[f.Package] = true
	x.addBase(f)
	x.reboot = x.reboot || f.rebootPending
	if a.Kind == ActHost {
		x.hostPVs = append(x.hostPVs, hostPV{
			pkg: f.Package, version: f.Version, vuln: f.VulnID, published: f.Published,
			hot: f.KEV || f.Exposed || (f.EPSSKnown && f.EPSS >= autoHotEPSS),
		})
	}
	for _, l := range f.Locations {
		if m := lockManager(l); m != "" {
			x.managers[m] = true
		}
	}
}

// count compte la faille du constat, une fois : exploitée, et pertinente dès qu'elle l'est sur
// une cible de l'action.
func (x *actAcc) count(f *Finding) {
	if _, seen := x.vulns[f.VulnID]; !seen {
		x.vulns[f.VulnID] = false
		if f.KEV {
			x.a.Exploited++
			x.kev = append(x.kev, f.VulnID)
		}
	}
	if f.Relevance == relevance.Relevant && !x.vulns[f.VulnID] {
		x.vulns[f.VulnID] = true
		x.a.Relevant++
	}
}

// appendFixes ajoute à fixes les versions corrigées (« 1.2.3, 2.0.1 ») pas encore vues.
func appendFixes(fixes []string, fixed string) []string {
	for fixed != "" {
		var v string
		v, fixed, _ = strings.Cut(fixed, ", ")
		if !slices.Contains(fixes, v) {
			fixes = append(fixes, v)
		}
	}
	return fixes
}

// lockManager : le gestionnaire de paquets qu'indique un lockfile ("" pour npm et les autres).
func lockManager(loc string) string {
	switch {
	case strings.HasSuffix(loc, "pnpm-lock.yaml") || strings.Contains(loc, "/.pnpm/"):
		return "pnpm"
	case strings.HasSuffix(loc, "yarn.lock"):
		return "yarn"
	case strings.HasSuffix(loc, "poetry.lock"):
		return "poetry"
	case strings.HasSuffix(loc, "uv.lock"):
		return "uv"
	}
	return ""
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
	case a.To != "" && newerVersion(a.To, a.From), a.SeriesChange:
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
	pr := actionPR(h.p, h.c, ActImage)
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

// actionPR : la PR p, pour la ligne qu'elle change (genre de la déclaration : image, helm).
func actionPR(p RepoPR, c PRChange, kind string) ActionPR {
	st := prOpen
	switch {
	case p.Merged:
		st = prMerged
	case p.Draft:
		st = "draft"
	case p.Conflict:
		st = "conflict"
	}
	leap := leapOf(c.Old, c.New)
	return ActionPR{
		Number: p.Number, URL: p.URL, Title: p.Title, To: c.New, State: st, CI: p.CI,
		Leap: leap, Prepare: leap == bump.Major || kind == ActImage && leavesSeries(c.Old, c.New),
	}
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
				out = append(out, actionPR(p, c, b.Kind))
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

// pickPR met en avant la plus haute PR qui reste dans la série quand il y en a une (une majeure se
// prépare à part, prSteps la cite), sinon la plus petite PR qui atteint la dernière version, sinon la plus haute ;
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
	if in := slices.DeleteFunc(slices.Clone(live), func(p ActionPR) bool { return p.Prepare }); len(in) > 0 {
		live = in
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

// gitRepo : le dépôt seul (coolify_git vaut « dépôt branche @commit »), ou celui de la cible
// voisine qui construit sur place l'image de celle-ci.
func gitRepo(f *Finding) string {
	r, _, _ := strings.Cut(strings.TrimSpace(cmpStr(f.CoolifyGit, f.BuiltFrom)), " ")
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

// depSteps : les étapes d'une dépendance à mettre à jour.
func depSteps(a *Action, x *actAcc) ([]string, string) {
	switch {
	case a.goBin != "":
		steps := []string{
			"Ce binaire Go est livré tout compilé par le paquet npm " + a.goBin + " : ses failles viennent de la version de Go qui l'a compilé, chez l'éditeur.",
			"Le projet n'a rien à recompiler : mettre " + a.goBin + " à jour (ou le paquet qui le tire), puis reconstruire l'image.",
		}
		if relevance.NpmBuildTool(a.goBin) {
			steps[1] += " Outil de build (souvent tiré par vite, tsx ou un autre outil) : s'il ne sert qu'au build, le garder hors de l'image finale suffit."
		}
		return steps, "npm update " + shellWord(a.goBin) // segment de chemin choisi par l'image
	case a.Package == goStdlib && a.Ecosystem == ecoGo:
		return []string{
			noteGoStdlib,
			"Monter la version de Go de l'image de build (ligne FROM golang:… du Dockerfile, ou directive go/toolchain de go.mod), puis reconstruire.",
		}, "go mod edit -toolchain=go" + strings.TrimPrefix(a.To, "v")
	}
	return append([]string{"Dépendance déclarée par votre projet : mettre à jour sa version et tester."}, redeploySteps(a, x)...), depCommand(a, x)
}

// howTo : les étapes, et la commande quand il y en a une.
func howTo(a *Action, x *actAcc, hostCmds map[string]string) ([]string, string) {
	sortPlaces(a)
	target, node, id := "", "", ""
	if len(a.Targets) > 0 {
		target, node, id = a.Targets[0].Name, a.Targets[0].Node, a.Targets[0].ID
	}
	switch a.Kind {
	case ActHost:
		return hostSteps(a, x, target, hostCommandFor(hostCmds, node, target, id))
	case ActKernel:
		return kernelSteps(a, x, target, hostCommandFor(hostCmds, node, target, id))
	case ActImage:
		placeTitle(a, x)
		return imageSteps(a, x)
	case ActRebuild:
		return rebuildSteps(a, x)
	case ActDep:
		return depSteps(a, x)
	case ActDeps:
		return depsSteps(a, x)
	case ActService:
		describeService(a, x)
		return serviceSteps(a, x, hostCommandFor(hostCmds, node, target, id))
	case ActExpose, ActHarden:
		return dbSteps(a, x)
	case ActRestart:
		return restartSteps(a, x.restart, target)
	case ActBackup, ActOSEnd, ActCoverage, ActUnread, ActVersion:
		return upkeepSteps(a, x)
	case ActMitigate:
		return []string{
			noteMitigate,
			"Retirer le port public, placer la cible derrière une authentification ou un VPN, ou l'arrêter si la coupure est tolérable.",
		}, ""
	}
	return nil, ""
}

// upkeepSteps : les gestes d'entretien qui ne viennent d'aucune faille (sauvegarde, système en
// fin de support, nœuds sans Argonis, cibles non lues).
func upkeepSteps(a *Action, x *actAcc) ([]string, string) {
	switch a.Kind {
	case ActBackup:
		return backupSteps(a, x)
	case ActOSEnd:
		return osEndSteps(a, x)
	case ActCoverage:
		return coverageSteps(a, x)
	case ActVersion:
		return versionSteps(a), ""
	}
	return unreadSteps(a)
}

// depsSteps : dépendances indirectes. La première étape nomme les paquets et leur version
// cible ; le lockfile n'est cité que si un manifeste ou un lockfile a été vu (pas pour une
// archive .jar copiée dans l'image), et les paquets copiés se remplacent là où ils sont ajoutés.
func depsSteps(a *Action, x *actAcc) ([]string, string) {
	var steps []string
	if len(a.Packages) > 0 {
		steps = append(steps, "À monter : "+a.Upgrades(3, true)+".")
	}
	// « Copiés » seulement sur preuve : un fichier connu hors de tout manifeste. Sans aucun
	// emplacement (secondaire ancien), la marche habituelle du lockfile.
	copied := slices.ContainsFunc(a.Packages, func(p ActionPackage) bool { return p.Where != "" })
	if !x.manifest && copied {
		steps = append(steps, "Aucun manifeste ni lockfile n'a été vu pour ces paquets : ils ont été copiés tels quels (archive .jar, dossier node_modules ou site-packages). Les monter là où ils sont ajoutés (Dockerfile, script d'installation ou projet qui les fournit).")
		return append(steps, redeploySteps(a, x)...), ""
	}
	steps = append(steps, noteIndirect)
	if len(a.Via) > 0 {
		steps = append(steps, "Les paquets vulnérables viennent surtout de : "+strings.Join(a.Via, ", ")+". Mettre ces dépendances à jour les corrige le plus souvent.")
	}
	// Sans dépendance directe nommée, pas de « Sinon » : la remarque qui précède peut être
	// dite une fois en tête de page, la consigne doit se lire seule.
	refresh := "Rafraîchir le lockfile dans les limites des versions déclarées."
	if len(a.Via) > 0 {
		refresh = "Sinon, rafraîchir le lockfile dans les limites des versions déclarées."
	}
	steps = append(steps, refresh)
	if copied {
		steps = append(steps, "Les paquets suivis de leur fichier ne sont déclarés dans aucun manifeste vu : ils ont été copiés tels quels, les monter là où ils sont ajoutés (Dockerfile, script d'installation ou projet qui les fournit).")
	}
	steps = append(steps, redeploySteps(a, x)...)
	return steps, depsCommand(a, x)
}

// rebuildSteps : reconstruire une image sur une base à jour.
func rebuildSteps(a *Action, x *actAcc) ([]string, string) {
	steps := append(append(append([]string{noteBaseImage}, sameBaseStep(a)...), buildSteps(a)...),
		"Si la base est figée sur une ancienne version (ex. node:18), passer à une version maintenue.")
	steps = append(steps, redeploySteps(a, x)...)
	if len(x.users) > 0 {
		steps = append(steps, "Cette image est construite ici et utilisée aussi par "+strings.Join(x.users, ", ")+" : les redémarrer ensuite pour qu'ils prennent la nouvelle image.")
	}
	return steps, "docker build --pull --no-cache ."
}

// Remarques générales des gestes, les mêmes mot pour mot partout (voir Action.Notes).
const (
	noteUpTo      = "Le nombre de failles corrigées dépend de ce que l'éditeur a intégré dans la nouvelle version."
	noteBaseImage = "Les paquets viennent de l'image de base (ligne FROM du Dockerfile) : la reconstruire sans cache récupère leurs correctifs."
	noteGoStdlib  = "Ces failles sont dans la bibliothèque standard de Go, figée dans le binaire à la compilation."
	noteIndirect  = "Ces paquets ne sont pas déclarés par votre projet : ils arrivent avec d'autres dépendances."
	noteMitigate  = "Aucune version corrigée n'est publiée, et la faille est exploitée en vrai sur une cible joignable d'Internet."
)

// notesIn : les remarques générales parmi les étapes d'un geste, dans leur ordre.
func notesIn(steps []string) []string {
	var out []string
	for _, st := range steps {
		switch st {
		case noteUpTo, noteBaseImage, noteGoStdlib, noteIndirect, noteMitigate:
			out = append(out, st)
		}
	}
	return out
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
