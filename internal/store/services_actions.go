package store

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Gestes des services de l'hôte (ActService).
//
// Les failles des paquets d'un service (postgresql-15, mariadb…) quittent le geste « paquets de
// l'hôte » : mettre à jour PostgreSQL n'est pas une mise à jour système comme une autre (coupure,
// procédure propre, fin de support). Un service installé depuis le dépôt de son éditeur (PGDG,
// MongoDB…) a en plus un geste sans faille connue quand une version plus récente de sa branche
// est publiée, ou quand sa branche n'est plus maintenue : c'est le seul geste possible pour
// MongoDB, que les avis des distributions ne décrivent pas. Un paquet de la distribution suit
// les correctifs de la distribution : la fin de support amont n'y est qu'une information.

// ActionService décrit le service d'un geste ActService.
type ActionService struct {
	Name    string // produit du catalogue (postgresql)
	Label   string // PostgreSQL
	Version string // version installée ("" : inconnue)
	Branch  string // branche (« 15 »)
	Latest  string // dernière version publiée de la branche ("" : inconnue)
	EOL     time.Time
	Ended   bool   // la branche n'est plus maintenue par l'éditeur
	Migrate bool   // le geste est une migration vers une branche maintenue
	Vendor  bool   // paquet du dépôt de l'éditeur
	Public  bool   // écoute en public
	Reach   string // joignabilité (reach.go) : ReachInternet, ReachCheck (à vérifier), ReachLocal
	State   string
	Ports   []string
	// Serveur sans paquet (installé à la main) : son binaire, et d'où vient sa version
	// (services.FromPath, services.FromBinary ; "" avec Version vide : inconnue).
	Unpackaged  bool
	Exe         string
	VersionFrom string
	// Risks : réglages dangereux constatés dans sa configuration (gestes expose et harden).
	Risks []ServiceRisk
}

func serviceKey(h *HostService) string {
	if h.clusterWide() {
		return ActService + "|k8s:" + h.Cluster + "|" + h.Name
	}
	return ActService + "|" + h.TargetID + "|" + h.Name + "|" + h.Package + "|" + h.Version
}

// clusterWide : le service est le k3s d'un nœud de cluster connu. Il se met à jour pour tout le
// cluster, nœud par nœud : un seul geste pour tous ses nœuds, quelles que soient leurs versions.
func (h HostService) clusterWide() bool {
	return h.Name == services.IDK3s && h.Cluster != ""
}

// outsideDistro : le service ne vient pas de la distribution (dépôt de l'éditeur, ou pas de
// paquet du tout) : la distribution ne le corrige pas, sa fin de support est la sienne.
func (h HostService) outsideDistro() bool {
	return h.Vendor || h.Package == ""
}

// needsVendorAction : un service hors distribution dont la branche n'est plus maintenue ou a
// une version plus récente publiée appelle un geste, même sans faille connue. Un serveur qui
// tourne sans paquet et dont la version n'a pas pu être lue aussi : rien ne dit ce qu'il a.
func needsVendorAction(h *HostService) bool {
	if h.Package == "" && h.Version == "" {
		return h.State == services.StateRunning
	}
	return h.outsideDistro() && h.Known && h.Version != "" && (h.Ended || h.Behind())
}

// serviceOnlyActions ajoute les gestes des services sans faille corrigeable connue.
func serviceOnlyActions(acc map[string]*actAcc, sn *snapshot) {
	if len(sn.services) == 0 {
		return
	}
	names := make(map[string]TargetSummary, len(sn.targets))
	for _, t := range sn.targets {
		names[t.ID] = t
	}
	for id, hs := range sn.services {
		t, ok := names[id]
		if !ok {
			continue
		}
		for i := range hs {
			h := &hs[i]
			k := serviceKey(h)
			if !needsVendorAction(h) {
				joinDistroNodes(acc, h, t)
				continue
			}
			if x, done := acc[k]; done {
				x.joinCluster(h, t)
				continue
			}
			acc[k] = &actAcc{
				a: Action{
					ID: k, Kind: ActService, Project: t.Node, Ecosystem: h.Ecosystem, Deploy: t.Deploy,
					Targets: []ActionTarget{{ID: t.ID, Name: t.Name, Node: t.Node}},
				},
				vulns: map[string]bool{}, targets: map[string]bool{t.ID: true}, via: map[string]int{}, ecos: map[string]bool{h.Ecosystem: true},
				pkgs: map[string]bool{}, managers: map[string]bool{}, svc: h,
			}
		}
	}
}

// joinCluster ajoute au geste de k3s d'un cluster un nœud de plus (sans faille, mais en retard).
func (x *actAcc) joinCluster(h *HostService, t TargetSummary) {
	if !h.clusterWide() || x.targets[t.ID] {
		return
	}
	x.targets[t.ID] = true
	x.a.Targets = append(x.a.Targets, ActionTarget{ID: t.ID, Name: t.Name, Node: t.Node, Cluster: h.Cluster})
	x.attach(h, nil)
}

// serviceWhere : où agir, pour le titre (« sur app1 », « sur le cluster prod (3 nœuds) »).
func serviceWhere(a *Action, x *actAcc, h *HostService) string {
	if h.clusterWide() {
		a.Project = h.Cluster
		where := " sur le cluster " + h.Cluster
		if n := len(x.nodeTargets()) + len(x.others); n > 1 {
			where += " (" + strconv.Itoa(n) + " nœuds)"
		}
		return where
	}
	if len(a.Targets) > 0 {
		return " sur " + a.Targets[0].Name
	}
	return ""
}

// describeService donne au geste son titre, ses versions et son service.
func describeService(a *Action, x *actAcc) {
	h := x.svc
	if h == nil {
		describeBundled(a, x)
		return
	}
	to := ""
	for _, v := range x.fixesFor() {
		u := services.Upstream(v)
		if h.Name == services.IDK3s {
			u = v // la révision compte : 1.27.15+k3s2
		}
		if h.newer(u, to) {
			to = u
		}
	}
	if h.outsideDistro() && h.Known && h.newer(h.Latest, to) {
		to = h.Latest
	}
	if !h.newer(to, h.Version) {
		to = ""
	}
	a.Package, a.From, a.To = h.Package, h.Version, to
	a.Service = &ActionService{
		Name: h.Name, Label: h.Label, Version: h.Version, Branch: h.Branch, Latest: h.Latest, EOL: h.EOL, Ended: h.Ended,
		Migrate: h.outsideDistro() && h.Ended, Vendor: h.Vendor, Public: h.Public, Reach: h.Reach(), State: h.State, Ports: h.Ports(),
		Unpackaged: h.Package == "", Exe: h.Exe, VersionFrom: h.VersionFrom,
	}
	where := serviceWhere(a, x, h)
	switch {
	case h.Version == "":
		a.Title = "Vérifier " + h.Label + where + " (installé hors paquets, version inconnue)"
	case a.Service.Migrate:
		a.Title = "Migrer " + h.Label + " " + h.Branch + " (" + endedSince(h) + ")" + where
	case to != "":
		a.Title = "Mettre à jour " + h.Label + " " + h.Version + " → " + to + where
	default:
		a.Title = strings.TrimSpace("Mettre à jour "+h.Label+" "+h.Version) + where
	}
	if x.hasComponents() {
		a.Title += " : corrige aussi " + x.componentsLabel()
	}
}

// endedSince : « plus maintenu depuis nov. 2024 », ou « plus maintenu » sans date.
func endedSince(h *HostService) string {
	return "plus maintenu" + endedWhen(h)
}

// endedWhen : « depuis nov. 2024 », précédé d'une espace, ou rien sans date ; pour une phrase
// qui dit déjà « n'est plus maintenue » (sans le redire, ni l'accorder de travers).
func endedWhen(h *HostService) string {
	if h.EOL.IsZero() {
		return ""
	}
	return " depuis " + monthYear(h.EOL)
}

var moisCourts = [...]string{"janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."}

func monthYear(t time.Time) string {
	return moisCourts[t.Month()-1] + " " + t.Format("2006")
}

// serviceSteps : les étapes d'un geste de service, et la commande quand elle est sûre (même
// branche, paquet de la distribution ou dont le nom porte la branche).
func serviceSteps(a *Action, x *actAcc, override string) ([]string, string) {
	h, sv := x.svc, a.Service
	if steps, ok := distroSteps(a, x); ok {
		return steps, ""
	}
	if h == nil || sv == nil {
		return nil, ""
	}
	prod, _ := services.Lookup(h.Name)
	target := ""
	if len(a.Targets) > 0 {
		target = a.Targets[0].Name
	}
	steps := stateSteps(h, sv)
	if h.Package == "" || sv.Migrate {
		return migrateOrUnpackaged(a, h, steps)
	}
	if h.Ended {
		steps = append(steps, "La branche "+h.Branch+" n'est plus maintenue en amont"+endedWhen(h)+" : la distribution peut encore la corriger, mais prévoir la migration vers une branche maintenue.")
	}
	if h.Vendor {
		steps = append(steps, "Paquet du dépôt de l'éditeur, hors distribution : la mise à jour vient de ce dépôt, en restant sur la branche "+h.Branch+".")
	}
	steps = append(steps, "Mise à jour mineure de la même branche, sans migration des données ; le service redémarre : courte coupure.")
	if override != "" {
		return append(steps, "Lancer la procédure de mise à jour de "+target+" avec votre outil de déploiement (voir la commande)."), override
	}
	if prod.NoCommand || (h.Vendor && !prod.BranchInPackage) {
		return append(steps, "Suivre la procédure de mise à jour de l'éditeur (tous les composants à la même version)."), ""
	}
	cmd := packageUpgrade(h.Ecosystem, h.Binaries)
	if cmd == "" {
		return steps, ""
	}
	step, cmd := upgradeOn(a.Deploy, target, cmd)
	return append(steps, step), cmd
}

// packageUpgrade : la mise à jour des paquets binaires d'une source, sans rien installer d'autre.
// Les noms ont été vérifiés à l'ingestion ; ils sont protégés ici en plus.
func packageUpgrade(eco string, pkgs []string) string {
	if len(pkgs) == 0 {
		return ""
	}
	quoted := make([]string, len(pkgs))
	for i, p := range pkgs {
		quoted[i] = shellWord(p)
	}
	list := strings.Join(quoted, " ")
	base, _, _ := strings.Cut(eco, ":")
	switch base {
	case "Debian", "Ubuntu":
		return "apt-get update && apt-get install --only-upgrade -y " + list
	case "Red Hat", "Rocky Linux", "AlmaLinux", "Fedora":
		return "dnf upgrade -y " + list
	case "SUSE", "openSUSE":
		return "zypper update -y " + list
	case "Alpine":
		return "apk upgrade " + list
	}
	return ""
}

// shellWord : un mot sûr pour le shell, tel quel s'il n'a que des caractères de nom de paquet,
// sinon entre apostrophes.
func shellWord(s string) string {
	if services.ValidName(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// stateSteps : ce que l'état du service ajoute (écoute publique, arrêté).
func stateSteps(h *HostService, sv *ActionService) []string {
	var steps []string
	switch {
	case !sv.Public || openDB(h): // une base ouverte a son propre geste (ActExpose)
	case h.Reach() == ReachCheck:
		steps = append(steps, h.Label+" écoute sur toutes les interfaces (port "+strings.Join(sv.Ports, ", ")+
			"), mais la machine n'a aucune adresse publique : joignable du réseau privé, d'Internet seulement si un port lui est redirigé. S'il n'a pas à être joint d'ailleurs, le lier à l'adresse locale.")
	default:
		steps = append(steps, h.Label+" écoute sur toutes les interfaces ou une adresse publique (port "+strings.Join(sv.Ports, ", ")+
			") : ses failles sont exposées. S'il n'a pas à être joignable de l'extérieur, le lier à l'adresse locale ou au réseau privé, ou filtrer le port.")
	}
	if sv.State == services.StateStopped {
		steps = append(steps, h.Label+" est installé mais ne tourne pas : le désinstaller s'il ne sert plus.")
	}
	return steps
}

// migrateOrUnpackaged : les étapes d'un serveur sans paquet, ou d'une migration vers une
// branche maintenue : la sauvegarde d'abord, puis le chemin de montée, puis la vérification.
func migrateOrUnpackaged(a *Action, h *HostService, steps []string) ([]string, string) {
	if h.Package == "" {
		steps = append(steps, unpackagedSteps(h)...)
	} else {
		steps = append(steps, "La branche "+h.Branch+" "+ofLabel(h.Label)+" n'est plus maintenue par l'éditeur"+endedWhen(h)+" : aucun correctif de sécurité n'y sera plus publié.")
	}
	if !a.Service.Migrate {
		return steps, ""
	}
	a.Verify = versionCheck(h)
	cmd := backupCommand(h, a.Deploy)
	steps = append(steps, backupStep(h, cmd), migrateStep(h))
	if a.Verify != "" {
		steps = append(steps, verifyStep(h))
	}
	return steps, cmd
}

// backupCommand : la sauvegarde complète à faire avant une migration, la première commande
// sûre de ce geste ("" : pas de commande sûre, ou instance : à faire dans l'invité).
func backupCommand(h *HostService, d *report.Deploy) string {
	if d != nil && (d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox) {
		return ""
	}
	// La sauvegarde contient toute la base, empreintes de mots de passe comprises : umask 077
	// dans un sh à part (sans toucher l'umask du shell de l'utilisateur, fish compris). Pas de
	// tube vers gzip : un dump raté ne doit pas laisser une archive valide et vide.
	file := h.Name + "-" + h.Branch + "-$(date +%F)"
	var dump string
	switch h.Name {
	case svcPostgreSQL:
		dump = "sudo -u postgres pg_dumpall > " + file + ".sql && gzip " + file + ".sql"
	case svcMongoDB:
		dump = "mongodump --archive=" + file + ".gz --gzip"
	case svcMySQL, svcMariaDB:
		dump = "sudo mysqldump --all-databases --single-transaction --routines --events > " + file + ".sql && gzip " + file + ".sql"
	case svcRedis, svcValkey:
		dump = h.Name + "-cli --rdb " + file + ".rdb"
	default:
		return ""
	}
	return "sh -c 'umask 077 && " + dump + "'"
}

// versionCheck : la commande qui montre la version qui tourne, après coup.
func versionCheck(h *HostService) string {
	switch h.Name {
	case svcPostgreSQL:
		return "sudo -u postgres psql -tAc 'SHOW server_version'"
	case svcMongoDB:
		return "mongosh --quiet --eval 'db.version()'"
	case svcMySQL, svcMariaDB:
		return "sudo mysql -NBe 'SELECT VERSION()'"
	case svcRedis, svcValkey:
		return h.Name + "-cli INFO server | grep _version"
	case svcElastic, svcOpenSearch:
		return searchVersionCheck(h)
	}
	return versionCommand(h)
}

// unpackagedSteps : un serveur qui tourne sans paquet (archive de l'éditeur, compilation) se
// met à jour comme il a été installé ; Argonis ne propose pas de commande.
func unpackagedSteps(h *HostService) []string {
	bin := ""
	if h.Exe != "" {
		bin = " (" + h.Exe + ")"
	}
	if h.Version == "" {
		return []string{
			h.Label + " tourne sans paquet connu" + bin + " : sa version n'a pu être lue ni dans le chemin du binaire ni dans le binaire, et Argonis n'exécute rien pour la demander. Ses failles ne peuvent donc pas être rapprochées.",
			"Relever la version (" + versionCommand(h) + "), puis l'installer de préférence depuis la distribution ou le dépôt de l'éditeur pour qu'elle soit suivie.",
		}
	}
	from := "dans le chemin du binaire"
	if h.VersionFrom == services.FromBinary {
		from = "dans le binaire"
	}
	steps := []string{h.Label + " est installé hors des paquets" + bin + " ; version " + h.Version + " lue " + from + ", sans rien exécuter."}
	if h.Ended {
		return append(steps, "La branche "+h.Branch+" n'est plus maintenue"+endedWhen(h)+" : passer à une branche maintenue.")
	}
	return append(steps, "Le mettre à jour comme il a été installé (archive de l'éditeur, compilation), de préférence dans la même branche ; le service redémarre : courte coupure.")
}

// versionCommand : la commande qui affiche la version du serveur, à lancer soi-même.
func versionCommand(h *HostService) string {
	exe := path.Base(h.Exe)
	if h.Exe == "" {
		p, _ := services.Lookup(h.Name)
		if len(p.Exes) == 0 {
			return "voir sa documentation"
		}
		exe = p.Exes[0]
	}
	switch h.Name {
	case "nginx", "apache", "haproxy":
		return exe + " -v"
	case svcMemcached:
		return exe + " -V"
	}
	return exe + " --version"
}

// k3sSteps : k3s se met à jour nœud par nœud, les serveurs (plan de contrôle) avant les agents,
// et d'une branche à la fois : Kubernetes ne permet pas d'en sauter une. Argonis ne propose pas
// de commande : le script d'installation se relance avec les options propres à chaque nœud.
func k3sSteps(a *Action, x *actAcc, h *HostService) []string {
	nodes, oldest := k3sNodes(x, h)
	where := "sur " + strings.Join(nodes, ", ")
	if h.Cluster != "" {
		where = "sur les nœuds du cluster " + h.Cluster + " : " + strings.Join(nodes, ", ")
	}
	if h.Version == "" {
		steps := []string{
			"k3s tourne " + where + ", mais sa version n'a pu être lue dans le binaire, et Argonis n'exécute rien pour la demander.",
			"Relever la version de chaque nœud (kubectl get nodes, colonne VERSION), puis la tenir à jour comme ci-dessous.",
		}
		if x.hasComponents() {
			steps = append(steps, componentsStep(x))
		}
		return steps
	}
	steps := []string{"k3s " + where + " ; version la plus ancienne : " + oldest + oldestFrom(oldest == h.Version)}
	target := "la dernière version publiée de k3s pour la branche " + h.Branch
	switch {
	case strings.Contains(a.To, "+k3s"):
		target = "v" + a.To + " ou plus récente"
	case a.To != "":
		target = "v" + a.To + " ou plus récente, dans sa dernière révision k3s (+k3s1, +k3s2…)"
	}
	if h.Ended {
		steps = append(steps, "La branche "+h.Branch+" de Kubernetes n'est plus maintenue"+endedWhen(h)+" : k3s ne publie plus de correctif pour elle. "+
			"Monter d'une branche à la fois (ex. 1.30 → 1.31 → 1.32), jamais deux d'un coup, jusqu'à une branche maintenue.")
		target = "la dernière version de la branche suivante"
	}
	if x.hasComponents() {
		steps = append(steps, componentsStep(x))
		switch {
		case a.To != "" || h.Ended || h.Behind():
		case h.Known:
			steps = append(steps, "k3s est déjà à la dernière version publiée de sa branche : les correctifs de ces composants viendront avec une prochaine version de k3s, ou avec la branche suivante.")
		default:
			// Sans les données de fin de support (hors ligne, ARGONIS_EOL_URL=off), la dernière
			// version de la branche est inconnue : ne pas affirmer qu'elle est installée.
			steps = append(steps, "Argonis ne connaît pas la dernière version publiée de la branche "+h.Branch+" (données de fin de support indisponibles) : la chercher dans les versions publiées de k3s ; les correctifs de ces composants viennent avec une version plus récente de k3s.")
		}
	}
	return append(steps, k3sUpgradeStep(target, k3sTargetVersion(a, h)), noteK3sRestart)
}

// k3sNodes : les nœuds du geste de k3s, ceux sans Argonis avec la version que la liste des nœuds
// donne pour leur kubelet, et la plus ancienne version de tous.
func k3sNodes(x *actAcc, h *HostService) (nodes []string, oldest string) {
	targets := x.nodeTargets()
	nodes = make([]string, 0, len(targets)+len(x.others))
	for _, t := range targets {
		nodes = append(nodes, t.Name)
	}
	slices.Sort(nodes)
	oldest = h.Version
	for _, o := range x.others {
		nodes = append(nodes, o.name+" ("+o.version+", sans Argonis)")
		if v := strings.TrimPrefix(o.version, "v"); oldest != "" && h.newer(oldest, v) {
			oldest = v
		}
	}
	return nodes, oldest
}

// oldestFrom : d'où vient la version la plus ancienne du geste de k3s.
func oldestFrom(binary bool) string {
	if binary {
		return ", lue dans le binaire sans rien exécuter (kubectl get nodes donne celle de chaque nœud)."
	}
	return ", celle que la liste des nœuds donne pour son kubelet."
}

// k3sTargetVersion : ce que la commande pose pour le script d'installation, quand le geste connaît
// sa cible : la version exacte quand elle porte sa révision k3s (« INSTALL_K3S_VERSION=v1.33.4+k3s2 »),
// sinon le canal de sa branche, qui donne la dernière publiée (« INSTALL_K3S_CHANNEL=v1.33 ») : k3s
// publie parfois une +k3s2 ou une +k3s3 de la même version, avec ses propres correctifs, et deviner
// +k3s1 installerait la plus ancienne. "" : à choisir (branche finie, une branche à la fois).
func k3sTargetVersion(a *Action, h *HostService) string {
	switch {
	case h.Ended || a.To == "":
		return ""
	case strings.Contains(a.To, "+k3s"):
		return "INSTALL_K3S_VERSION=v" + a.To
	}
	parts := strings.SplitN(a.To, ".", 3)
	if len(parts) < 2 {
		return ""
	}
	return "INSTALL_K3S_CHANNEL=v" + parts[0] + "." + parts[1]
}
