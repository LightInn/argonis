package remote

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Plan est le plan d'action de l'API : ce que l'on peut faire maintenant, plutôt que la liste
// des failles (le même que la vue d'ensemble du dashboard, voir store.Actions).
type Plan struct {
	Actions          []Action `json:"actions"`
	Urgent           int      `json:"urgent"`
	Open             int      `json:"open"`
	Fixable          int      `json:"fixable"`
	Waiting          int      `json:"waiting"`
	WaitingExploited int      `json:"waiting_exploited"`
	// Ready : actions dont une PR est prête à fusionner, placées en tête de Actions (ajouté en v0.7).
	Ready int `json:"ready"`
	// OpenPR : Argonis peut-il ouvrir des PR (ajouté en v0.7). Renseigné par GET /api/v1/actions.
	OpenPR OpenPRInfo `json:"open_pr"`
	// NoRepo : aucun dépôt d'infrastructure connecté ; à dire une fois, les étapes des actions ne
	// le répètent plus (ajouté en v0.11).
	NoRepo bool `json:"no_repo"`
	// Kernels : le noyau de chaque machine dont le noyau a des failles (ajouté en v0.13). state :
	// update (un noyau publié corrige des failles : action « kernel », mettre à jour puis
	// redémarrer), reboot (le noyau corrigé est installé : redémarrer) ou waiting (rien à faire
	// avant le prochain noyau de la distribution : ses failles sont comptées dans waiting).
	Kernels []KernelState `json:"kernels"`
	// Decided : actions sur lesquelles une décision tient (ajouté en v0.14) : non urgentes, à part.
	Decided int `json:"decided"`
	// WaitingNever : parmi waiting, les failles qui attendent sur un système en fin de support
	// (ajouté en v0.17 ; depuis v0.18, même si elles attendent aussi ailleurs) : là, aucun
	// correctif ne viendra.
	WaitingNever int `json:"waiting_never"`
	// WaitingNeverPaid (v0.17) : l'un de ces systèmes a encore un support payant (ELTS de Debian) :
	// « jamais » s'entend hors de lui ; absent sinon.
	WaitingNeverPaid bool `json:"waiting_never_paid,omitempty"`
	// WaitingFollowed (v0.18) : parmi waiting, les failles qui attendent sur un système encore
	// suivi : un correctif peut venir. Une faille peut compter ici et dans WaitingNever.
	WaitingFollowed int `json:"waiting_followed"`
	// Units (v0.22) : ce que compte chaque nombre (voir units.go).
	Units map[string]string `json:"units"`
}

// ActionRestart : la machine attend un redémarrage (reboot, demandé par packages quand la
// distribution le dit), ou des services systemd tournent encore avec une bibliothèque remplacée.
type ActionRestart struct {
	Reboot   bool     `json:"reboot"`
	Packages []string `json:"packages"`
	Services []string `json:"services"`
}

// ActionAuto : l'outil de mise à jour automatique de la machine d'un geste `host`. State :
// `pending` (il installera ces correctifs de sécurité à son prochain passage : le geste n'est
// pas urgent) ou `stalled` (il ne passe plus, ou laisse attendre un correctif de sécurité).
type ActionAuto struct {
	Tool    string `json:"tool"`
	State   string `json:"state"`
	LastRun string `json:"last_run,omitempty"` // RFC 3339 ; absent : inconnu
}

func autoOf(a *store.ActionAuto) *ActionAuto {
	if a == nil {
		return nil
	}
	x := &ActionAuto{Tool: a.Tool, State: a.State}
	if !a.LastRun.IsZero() {
		x.LastRun = a.LastRun.UTC().Format(time.RFC3339)
	}
	return x
}

func restartOf(r *store.ActionRestart) *ActionRestart {
	if r == nil {
		return nil
	}
	return &ActionRestart{Reboot: r.Reboot, Packages: nonNil(r.Packages), Services: nonNil(r.Services)}
}

// KernelState est le noyau d'une machine.
type KernelState struct {
	TargetID string `json:"target_id"`
	Name     string `json:"name"`
	Node     string `json:"node"`
	State    string `json:"state"`
	Action   string `json:"action,omitempty"` // id de l'action « kernel »
	// Livepatch (v0.22) : les correctifs à chaud actifs du noyau, séparés par des virgules ; absent si aucun.
	Livepatch       string   `json:"livepatch,omitempty"`
	Fixes           int      `json:"fixes"`
	Waiting         int      `json:"waiting"`
	WaitingRelevant int      `json:"waiting_relevant"`
	Exploited       []string `json:"exploited"`
	Urgent          bool     `json:"urgent"`
	// OSEnded (v0.17) : le système de la machine n'est plus suivi par la sécurité (« Debian 11 ») :
	// aucun noyau ne viendra ; absent sinon.
	OSEnded string `json:"os_ended,omitempty"`
}

// Action est un geste et ce qu'il corrige.
type Action struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	Title     string         `json:"title"`
	Project   string         `json:"project"`
	Targets   []ActionTarget `json:"targets"`
	Ecosystem string         `json:"ecosystem"`
	Package   string         `json:"package"`
	From      string         `json:"from"`
	To        string         `json:"to"`
	Via       []string       `json:"via"`
	Vulns     []string       `json:"vulns"`
	Fixes     int            `json:"fixes"`
	// Relevant : parmi les failles corrigées, celles qui concernent l'utilisateur (pertinentes).
	// Zéro : geste d'entretien, il ne corrige que du bruit (ajouté en v0.11).
	Relevant  int      `json:"relevant"`
	Before    int      `json:"before"`
	After     int      `json:"after"`
	UpTo      bool     `json:"up_to"`
	Exploited int      `json:"exploited"`
	Urgent    bool     `json:"urgent"`
	Priority  int      `json:"priority"`
	Level     string   `json:"priority_level"`
	Steps     []string `json:"steps"`
	Command   string   `json:"command"`
	// Verify : la commande qui vérifie après coup que le geste a pris (champ ajouté, absent
	// sinon) : adresse d'écoute d'une base fermée, version après une migration.
	Verify string `json:"verify,omitempty"`
	// ToCheck : exposition à vérifier, pas urgente (kind expose sur une machine sans adresse
	// publique, rien de déclaré ; champ ajouté, absent sinon).
	ToCheck  bool         `json:"to_check,omitempty"`
	Links    []ActionLink `json:"links"`
	Declared []ActionDecl `json:"declared"`
	// DeclAmbiguous : plusieurs déclarations possibles, rien ne permet de choisir (ajouté en v0.7).
	DeclAmbiguous bool `json:"declared_ambiguous,omitempty"`
	// VersionCheck : pour une image ou un chart, ce qu'Argonis sait de la dernière version
	// (« newer » : à monter vers `to` ; « latest » : déjà à jour, ce cas ne forme plus d'action ;
	// « unknown » : n'a pas pu vérifier). Absent pour les autres gestes (ajouté en v0.7).
	VersionCheck string `json:"version_check,omitempty"`
	// Ajoutés en v0.7 : une déclaration n'a pas de PR (POST /api/v1/actions/open-pr peut l'ouvrir) ;
	// une PR ouverte, au CI vert et sans conflit attend d'être fusionnée.
	CanOpenPR bool `json:"can_open_pr"`
	// et corrige au moins une faille qui vous concerne ; jamais une montée majeure ou de série.
	ReadyToMerge bool `json:"ready_to_merge"`
	// Leap (v0.22) : l'ampleur de la montée proposée, patch, minor ou major (absent : pas une montée
	// de version, ou versions incomparables). Prepare : majeure ou changement de série, à préparer à
	// part. WaitFor : les actions à faire avant celle-ci (Elasticsearch avant Kibana).
	Leap    string   `json:"leap,omitempty"`
	Prepare bool     `json:"prepare,omitempty"`
	WaitFor []string `json:"wait_for,omitempty"`
	// Service : pour un geste `service`, le service de l'hôte concerné (ajouté en v0.11).
	Service *ActionService `json:"service,omitempty"`
	// Restart : pour un geste `restart`, ce qui attend un redémarrage ; pour un geste `kernel`,
	// ce que son redémarrage relance en plus (ajouté en v0.13, absent sinon).
	Restart *ActionRestart `json:"restart,omitempty"`
	// Auto : pour un geste `host`, la machine installe seule ses correctifs (unattended-upgrades,
	// dnf-automatic) et c'est ce qui décide du geste (ajouté en v0.14, absent sinon).
	Auto *ActionAuto `json:"auto,omitempty"`
	// OS : pour un geste `os_eol`, le système en fin de support (ajouté en v0.17, absent sinon).
	OS *ActionOSEnd `json:"os,omitempty"`
	// Unread : pour un geste `unread`, les cibles jamais lues (voir unread.go).
	Unread *ActionUnread `json:"unread,omitempty"`
	// Version : pour un geste `version`, le logiciel dont la version n'a pas été déterminée (voir
	// version.go).
	Version *ActionVersion `json:"version,omitempty"`
	// Ajoutés en v0.11, absents quand ils ne s'appliquent pas. Floating : image suivie par un tag
	// flottant (latest, s6, ou « 11 » qui suit sa série), vérifiée par condensat ; Numbered : sa
	// dernière version numérotée publiée. Series / NextSeries : la série en cours (« 7.17 ») et la
	// dernière version d'une autre série (« 9.6.0 »), pour information : `to` reste dans la série.
	// SeriesChange : la série n'a rien de plus récent (ou c'est inconnu), le seul geste est de
	// changer de série, à préparer à part (`to` vide). LocalBuild : image construite sur la
	// machine, sans registre : la reconstruire.
	Floating bool `json:"floating,omitempty"`
	// Pulled (v0.14) : l'image à jour est déjà sur la machine, les conteneurs tournent encore sur
	// l'ancienne (tag déplacé) : le geste est de les recréer, sans retélécharger.
	Pulled bool `json:"pulled,omitempty"`
	// Projects (v0.14) : un geste `rebuild` qui regroupe des projets construits sur la même image
	// de base (mêmes paquets vulnérables) les nomme ; `targets` porte toutes leurs cibles.
	Projects []string `json:"projects,omitempty"`
	// Decision (v0.14) : la décision prise sur le geste entier (absente sans décision). Quand elle
	// tient (lapsed faux), urgent est faux et le geste est compté dans decided.
	Decision     *ActionDecision `json:"decision,omitempty"`
	Numbered     string          `json:"numbered,omitempty"`
	Series       string          `json:"series,omitempty"`
	NextSeries   string          `json:"next_series,omitempty"`
	SeriesChange bool            `json:"series_change,omitempty"`
	LocalBuild   bool            `json:"local_build,omitempty"`
	// Notes (v0.11) : parmi `steps`, les remarques générales, les mêmes mot pour mot d'un geste à
	// l'autre ; un client qui montre plusieurs gestes peut les dire une fois.
	Notes []string `json:"notes,omitempty"`
	// Places (v0.12) : les objets Kubernetes à changer, un par release Helm, HelmRelease Flux,
	// application Argo CD, Kustomization Flux ou manifeste ; absent hors Kubernetes.
	Places []ActionPlace `json:"places,omitempty"`
	// Packages (v0.19) : pour une action `deps`, les paquets à monter et la version qui corrige
	// toutes leurs failles, les plus pressants d'abord ; absent pour les autres actions.
	Packages []ActionPackage `json:"packages,omitempty"`
	// Builds (v0.20) : pour une action `rebuild` ou `os_eol`, les images que vous construisez,
	// rangées par dossier, chacune avec le dépôt d'où elle l'est ; absent sinon.
	Builds []ActionBuild `json:"builds,omitempty"`
}

// ActionBuild est une image que vous construisez, touchée par une action `rebuild` ou `os_eol`.
type ActionBuild struct {
	Image   string   `json:"image"`
	Targets []string `json:"targets"`
	// Folder : le dossier de ses cibles, l'équipe qui la porte (absent : aucun).
	Folder string `json:"folder,omitempty"`
	// Repo, RepoURL : le dépôt d'où elle est construite (« forge.exemple.fr/paiement/api ») et son
	// adresse web ; Revision : le commit construit. Absents quand Argonis ne le sait pas.
	Repo     string `json:"repo,omitempty"`
	RepoURL  string `json:"repo_url,omitempty"`
	Revision string `json:"revision,omitempty"`
	// RepoFrom : d'où vient le dépôt, « label » (étiquette OCI org.opencontainers.image.source de
	// l'image) ou « coolify » ; absent avec repo.
	RepoFrom string `json:"repo_from,omitempty"`
	// Connected : ce dépôt est connecté à Argonis.
	Connected bool `json:"connected,omitempty"`
	// Dockerfile : la ligne FROM à monter dans le Dockerfile de ce dépôt connecté, la même que
	// dans `declared` (d'où POST /api/v1/actions/open-pr ouvre la PR) ; absente sinon.
	Dockerfile *ActionDecl `json:"dockerfile,omitempty"`
}

func buildsOf(bs []store.ActionBuild) []ActionBuild {
	if len(bs) == 0 {
		return nil
	}
	out := make([]ActionBuild, 0, len(bs))
	for i := range bs {
		b := &bs[i]
		x := ActionBuild{Image: b.Image, Targets: nonNil(b.Targets), Folder: b.Folder, Repo: b.Repo, RepoURL: b.RepoURL, Revision: b.Revision, Connected: b.Connected}
		switch {
		case b.Repo == "":
		case b.Labeled:
			x.RepoFrom = "label"
		default:
			x.RepoFrom = "coolify"
		}
		if b.Dockerfile != nil {
			d := declOf(*b.Dockerfile)
			x.Dockerfile = &d
		}
		out = append(out, x)
	}
	return out
}

// declOf convertit une déclaration du store.
func declOf(d store.ActionDecl) ActionDecl {
	xd := ActionDecl{Repo: d.Repo, File: d.File, Line: d.Line, Current: d.Current, Latest: d.Latest, Link: d.Link, Name: d.Name, CanOpenPR: d.CanOpenPR()}
	if d.PR != nil {
		pr := prOf(*d.PR)
		xd.PR = &pr
	}
	for _, p := range d.PRs {
		xd.PRs = append(xd.PRs, prOf(p))
	}
	return xd
}

// ActionPackage est un paquet qu'une action `deps` fait monter.
type ActionPackage struct {
	Name string `json:"name"`
	From string `json:"from"`
	To   string `json:"to"`
	// Where : le fichier à remplacer quand aucun manifeste ni lockfile ne déclare le paquet
	// (archive .jar copiée dans l'image) ; absent sinon.
	Where     string   `json:"where,omitempty"`
	Vulns     []string `json:"vulns"`
	Exploited bool     `json:"exploited,omitempty"`
}

func packagesOf(ps []store.ActionPackage) []ActionPackage {
	if len(ps) == 0 {
		return nil
	}
	out := make([]ActionPackage, 0, len(ps))
	for _, p := range ps {
		out = append(out, ActionPackage{Name: p.Name, From: p.From, To: p.To, Where: p.Path(), Vulns: p.Vulns, Exploited: p.Exploited})
	}
	return out
}

// ActionPlace est un objet Kubernetes à changer pour un geste.
type ActionPlace struct {
	Cluster   string   `json:"cluster,omitempty"`
	Namespace string   `json:"namespace,omitempty"`
	Manager   string   `json:"manager"` // helm, flux-helm, argocd, flux-kustomize, kubectl (manifeste)
	Name      string   `json:"name"`    // release, application, Kustomization ; charge de travail pour kubectl
	Label     string   `json:"label"`   // « la HelmRelease boutique/web »
	Workloads []string `json:"workloads"`
	Nodes     []string `json:"nodes"`
}

// ActionTarget est une cible touchée par une action.
type ActionTarget struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Node    string `json:"node"`
	Cluster string `json:"cluster,omitempty"` // v0.12 : cluster Kubernetes d'un pod
	// Nodes : nœuds où tourne la même charge de travail Kubernetes, quand plusieurs en
	// rapportent chacun ses réplicas (absent : un seul nœud).
	Nodes []string `json:"nodes,omitempty"`
}

// ActionLink mène là où le geste se fait.
type ActionLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// ActionDecl est une version écrite dans un dépôt d'infrastructure surveillé.
type ActionDecl struct {
	Repo    string `json:"repo"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Current string `json:"current"`
	Latest  string `json:"latest"`
	Link    string `json:"link"`
	// Ajoutés en v0.7, absents sans demande de fusion.
	Name string     `json:"name,omitempty"`
	PR   *ActionPR  `json:"pr,omitempty"`
	PRs  []ActionPR `json:"prs,omitempty"`
	// CanOpenPR (v0.7) : aucune PR ne monte cette ligne, Argonis peut en ouvrir une.
	CanOpenPR bool `json:"can_open_pr"`
}

// ActionPR est une demande de fusion (Renovate) qui modifie la ligne. state : open, draft,
// conflict ou merged ; ci : success, failure, pending ou vide.
type ActionPR struct {
	Number int    `json:"number"`
	URL    string `json:"url"`
	Title  string `json:"title"`
	To     string `json:"to"`
	State  string `json:"state"`
	CI     string `json:"ci"`
	// Leap (v0.22) : l'ampleur de la montée, patch, minor ou major ; absent : les versions ne se
	// comparent pas. Prepare : majeure, ou vers une autre série : à préparer, à ne pas recommander.
	Leap    string `json:"leap,omitempty"`
	Prepare bool   `json:"prepare,omitempty"`
}

func prOf(p store.ActionPR) ActionPR {
	return ActionPR{Number: p.Number, URL: p.URL, Title: p.Title, To: p.To, State: p.State, CI: p.CI, Leap: p.Leap, Prepare: p.Prepare}
}

// PlanOf convertit le plan du store.
func PlanOf(p store.ActionPlan) Plan {
	// Les PR prêtes à fusionner d'abord, sans changer l'ordre de priorité dans chaque groupe.
	p.Actions = slices.Clone(p.Actions)
	store.ReadyFirst(p.Actions)
	out := Plan{
		Units: planUnits, Actions: []Action{}, Urgent: p.Urgent, Open: p.Open, Fixable: p.Fixable, Waiting: p.Waiting, WaitingExploited: p.WaitingExploited, Ready: store.ReadyCount(p.Actions), NoRepo: p.NoRepo, Kernels: []KernelState{}, Decided: p.Decided, WaitingNever: p.WaitingNever, WaitingNeverPaid: p.WaitingNeverPaid,
		WaitingFollowed: p.WaitingFollowed,
	}
	for _, k := range p.Kernels {
		out.Kernels = append(out.Kernels, KernelState{
			Livepatch: k.Livepatch,
			TargetID:  k.TargetID, Name: k.Name, Node: k.Node, State: k.State, Action: k.Action, Fixes: k.Fixes,
			Waiting: k.Waiting, WaitingRelevant: k.WaitingRelevant, Exploited: nonNil(k.Exploited), Urgent: k.Urgent, OSEnded: k.OSEnded,
		})
	}
	for _, a := range p.Actions {
		x := Action{
			ID: a.ID, Kind: a.Kind, Title: a.Title, Project: a.Project, Ecosystem: a.Ecosystem, Package: a.Package,
			From: a.From, To: a.To, Via: nonNil(a.Via), Vulns: nonNil(a.Vulns), Fixes: a.Fixes, Before: a.Before, After: a.After,
			UpTo: a.UpTo, Relevant: a.Relevant, Exploited: a.Exploited, Urgent: a.Urgent, Priority: a.Priority, Level: store.PriorityLevel(a.Priority),
			Steps: nonNil(a.Steps), Command: a.Command, Verify: a.Verify, ToCheck: a.ToCheck, Targets: []ActionTarget{}, Links: []ActionLink{}, Declared: []ActionDecl{},
			CanOpenPR: a.CanOpenPR(), ReadyToMerge: a.ReadyToMerge(), Leap: a.Leap(), Prepare: a.ToPrepare(), WaitFor: a.Wait,
			Floating: a.Floating, Pulled: a.Pulled, Projects: a.Projects, Numbered: a.Numbered, Series: a.Series, NextSeries: a.NextSeries, SeriesChange: a.SeriesChange, LocalBuild: a.LocalBuild, Notes: a.Notes,
		}
		for _, t := range a.Targets {
			x.Targets = append(x.Targets, ActionTarget{ID: t.ID, Name: t.Name, Node: t.Node, Cluster: t.Cluster, Nodes: t.Nodes})
		}
		for _, l := range a.Links {
			x.Links = append(x.Links, ActionLink{Label: l.Label, URL: l.URL})
		}
		for _, d := range a.Declared {
			x.Declared = append(x.Declared, declOf(d))
		}
		x.DeclAmbiguous = a.DeclAmbiguous
		x.VersionCheck = a.VersionCheck
		x.Service = actionServiceOf(a.Service)
		x.Restart = restartOf(a.Restart)
		x.Places = placesOf(a.Places)
		x.Auto = autoOf(a.Auto)
		x.OS = osEndOf(a.OS)
		x.Unread = unreadOf(a.Unread)
		x.Version = versionOf(a.Version)
		x.Decision = decisionOf(a.Decision)
		x.Packages = packagesOf(a.Packages)
		x.Builds = buildsOf(a.Builds)
		out.Actions = append(out.Actions, x)
	}
	return out
}

func (s *Server) actions(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	p, err := s.Store.Actions(ctx, q.Get("project"), q.Get("target"))
	if err != nil {
		s.internal(w, err)
		return
	}
	out := PlanOf(p)
	if out.OpenPR, err = s.openPRInfo(ctx); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// placesOf : les objets Kubernetes d'un geste, pour l'API (omis par omitempty s'il n'y en a pas).
func placesOf(ps []store.ActionPlace) []ActionPlace {
	out := make([]ActionPlace, 0, len(ps))
	for _, p := range ps {
		out = append(out, ActionPlace{Cluster: p.Cluster, Namespace: p.Namespace, Manager: p.Manager, Name: p.Name, Label: p.Label, Workloads: p.Workloads, Nodes: p.Nodes})
	}
	return out
}
