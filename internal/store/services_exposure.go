package store

import (
	"cmp"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
)

// Bases ouvertes sur Internet (ActExpose) et en fin de support.
//
// Pour une base de données ou un cache, les deux gestes qui comptent le plus ne sont pas des
// mises à jour : une base joignable d'Internet se fait voler ou chiffrer contre rançon sans
// aucune faille (mot de passe faible, absent, réglage par défaut), et une base en fin de
// support ne recevra plus aucun correctif. Ces deux gestes passent en tête du plan, urgents,
// avec une commande exacte et la façon de vérifier après coup. Une faille exploitée sans
// correctif sur la même base ne fait pas un second geste « Réduire l'exposition » : elle se
// range sous celui-ci.

// exposure : une base ou un cache qui tourne sur une machine et écoute en public.
type exposure struct {
	key string
	t   *TargetSummary
	svc *HostService // base de l'hôte ; nil : base en conteneur, toute la cible
	// Base en conteneur : le produit de l'image, ses publications ouvertes, et le relais
	// Coolify qui la publie (« <uuid>-proxy », "" : le conteneur lui-même).
	prod  services.Product
	ports []string
	relay string
	// admin : interface d'administration (admin.go) plutôt qu'une base ; ports : ses
	// publications (conteneur) ou ses adresses d'écoute (hôte).
	admin *services.AdminUI
	// Base de l'hôte : la machine fait tourner des conteneurs (Docker ou pods), qui la joignent
	// par le pont et non par 127.0.0.1 (services.Engine*, "" : aucun).
	containers string
	// check : la machine n'a aucune adresse publique et rien n'est déclaré : exposition à
	// vérifier, pas urgente (exposition.go) ; addrs : ses adresses.
	check bool
	addrs []string
}

// covers : le constat est celui de la base exposée (un paquet de son service, ou le conteneur).
func (e exposure) covers(sn *snapshot, f *Finding) bool {
	if e.admin != nil { // un programme de l'hôte n'est qu'une partie de la machine
		return e.t.Kind == KindContainer
	}
	return e.svc == nil || serviceOf(sn.services, f) == e.svc
}

// openDB : le service est une base ou un cache qui tourne et écoute en public.
func openDB(h *HostService) bool {
	return h.Public && h.State == services.StateRunning && (h.Category == services.CatDB || h.Category == services.CatCache)
}

// openDBs : les bases joignables d'Internet, par cible, calculées une fois par instantané.
func (sn *snapshot) openDBs() map[string][]exposure {
	sn.openOnce.Do(func() {
		sn.open = map[string][]exposure{}
		ctrs := sn.nodeContainers()
		for i := range sn.targets {
			t := &sn.targets[i]
			hs := sn.services[t.ID]
			for j := range hs {
				if h := &hs[j]; openDB(h) {
					sn.open[t.ID] = append(sn.open[t.ID], exposure{
						key: ActExpose + "|" + t.ID + "|" + h.Name + "|" + h.Package, t: t, svc: h, containers: engineOf(t, ctrs),
						check: h.Unsure, addrs: t.Addresses,
					})
				}
			}
		}
		hostAddrs := sn.containerDBs(sn.open)
		sn.adminExposures(sn.open, hostAddrs)
	})
	return sn.open
}

// engineOf : le moteur de conteneurs d'une machine. Elle le dit elle-même (processus, paquets) ;
// à défaut (secondaire plus ancien), ses cibles conteneur à son nom. Sous le chart Helm, les pods
// portent le nom du cluster et non celui de la machine : seule la machine le sait alors.
func engineOf(t *TargetSummary, ctrs map[string]string) string {
	return cmp.Or(t.ContainerEngine, ctrs[t.Node])
}

// nodeContainers : par machine, le moteur de ses conteneurs présents ("docker" l'emporte : son
// réseau est connu).
func (sn *snapshot) nodeContainers() map[string]string {
	out := map[string]string{}
	for i := range sn.targets {
		t := &sn.targets[i]
		if t.Kind != KindContainer || !t.Present {
			continue
		}
		if t.Deploy != nil && t.Deploy.Runtime == report.RuntimeKube {
			if out[t.Node] == "" {
				out[t.Node] = services.EngineKube
			}
			continue
		}
		out[t.Node] = services.EngineDocker
	}
	return out
}

// mitigateKeyOf : le geste d'un constat exploité sans correctif sur une cible exposée :
// réduire l'exposition de la cible, ou fermer la base exposée qui le porte (un geste, pas deux).
func (sn *snapshot) mitigateKeyOf(f *Finding) string {
	for _, e := range sn.openDBs()[f.TargetID] {
		if !e.check && e.covers(sn, f) { // une exploitée exposée ne se range pas sous « Vérifier »
			return e.key
		}
	}
	return mitigateKey(f)
}

// exposeActions ajoute un geste par base ouverte sur Internet.
func exposeActions(acc map[string]*actAcc, sn *snapshot) {
	for _, es := range sn.openDBs() {
		for i := range es {
			e := &es[i]
			t, ecos, eco, project := e.t, map[string]bool{}, "", e.t.Node
			switch {
			case e.svc != nil:
				eco = e.svc.Ecosystem
				ecos[eco] = true
			case e.admin != nil:
				project = adminProject(t)
			default:
				project = cmp.Or(t.Project, t.CoolifyProject, t.Name) // comme projectOf
			}
			acc[e.key] = &actAcc{
				a: Action{
					ID: e.key, Kind: ActExpose, Project: project, Ecosystem: eco, Deploy: t.Deploy, ToCheck: e.check,
					Targets: []ActionTarget{{ID: t.ID, Name: t.Name, Node: t.Node}},
				},
				vulns: map[string]bool{}, targets: map[string]bool{t.ID: true}, via: map[string]int{}, ecos: ecos,
				pkgs: map[string]bool{}, managers: map[string]bool{}, svc: e.svc, exp: e,
			}
		}
	}
}

// Priorités des gestes de tête : au-dessus du seuil « urgent » (70).
const (
	prioExposed = 90
	prioEnded   = 75
	// prioCheck : exposition à vérifier, sous le seuil « urgent ».
	prioCheck = 50
)

// headline marque urgents les gestes de tête : base ouverte sur Internet, base en fin de support.
func headline(a *Action) {
	switch {
	case a.Kind == ActExpose && a.ToCheck:
		a.Priority = max(a.Priority, prioCheck)
	case a.Kind == ActExpose:
		a.Urgent, a.Priority = true, max(a.Priority, prioExposed)
	case a.Kind == ActService && a.Service != nil && a.Service.Migrate && dbCategory(a.Service.Name):
		a.Urgent, a.Priority = true, max(a.Priority, prioEnded)
	}
}

// headRank : l'ordre des gestes de tête parmi les urgents (le plus haut d'abord).
func headRank(a *Action) int {
	switch {
	case a.ToCheck:
		return 0
	case a.Kind == ActExpose && a.Service != nil && len(a.Service.Risks) > 0:
		return 3
	case a.Kind == ActExpose:
		return 2
	case a.Kind == ActService && a.Service != nil && a.Service.Migrate && dbCategory(a.Service.Name):
		return 1
	}
	return 0
}

// dbCategory : le produit est une base de données ou un cache.
func dbCategory(name string) bool {
	p, ok := services.Lookup(name)
	return ok && (p.Category == services.CatDB || p.Category == services.CatCache)
}

// exposeSteps : titre, constat, comment fermer, comment vérifier.
func exposeSteps(a *Action, x *actAcc) ([]string, string) {
	h := x.svc
	if h == nil {
		switch {
		case x.exp != nil && x.exp.admin != nil:
			return adminSteps(a, x.exp)
		case x.exp != nil:
			return containerExposeSteps(a, x.exp)
		}
		return nil, ""
	}
	ports := publicPorts(h) // le port de transport d'un cluster, lié à 127.0.0.1, n'est pas ouvert
	if x.exp.check {
		a.Service = actionService(h, h.Risks())
		return checkSteps(a, x.exp, h.Label, ports, h.Label+" écoute sur "+strings.Join(publicListen(h.Listen), ", ")+", toutes les interfaces")
	}
	where := ""
	if len(a.Targets) > 0 {
		where = " sur " + a.Targets[0].Name
	}
	rs := h.Risks()
	state := "port " + strings.Join(ports, ", ") + " ouvert"
	if len(rs) > 0 {
		state += ", " + riskLabels(rs)
		a.Priority = max(a.Priority, prioRiskOpen)
	}
	a.Title = "Fermer " + h.Label + " à Internet" + where + " (" + state + ")"
	a.Service = actionService(h, rs)
	a.Verify = listenCheck(ports)
	steps := make([]string, 0, 5+len(rs))
	steps = append(steps,
		"Constaté : "+h.Label+" écoute sur "+strings.Join(publicListen(h.Listen), ", ")+", une adresse joignable de l'extérieur"+listenWhere(h)+". "+
			"Argonis ne voit pas le pare-feu : s'il filtre déjà ce port, la vérification depuis une autre machine le dira, et l'étiquette "+LabelInternal+" sur la machine le dit à Argonis.",
		noteOpenDB)
	steps = append(steps, riskSteps(rs)...)
	cmd, how := closeCommand(h, a.Deploy, x.exp.containers)
	steps = append(steps, how,
		"Si d'autres machines doivent la joindre : la lier plutôt à l'adresse privée, ou n'ouvrir le port qu'à elles par le pare-feu ("+firewallHint(ports)+").",
		"Vérifier ensuite : la commande de vérification ne doit plus montrer que 127.0.0.1 ou [::1] ; depuis une autre machine, « nc -zv <adresse publique> "+ports[0]+" » doit échouer. Argonis le constate au prochain inventaire : ce geste disparaît.")
	return steps, cmd
}

const noteOpenDB = "Une base ouverte sur Internet se fait voler ou chiffrer contre rançon sans aucune faille : un mot de passe faible ou absent suffit. La fermer passe avant ses mises à jour."

// publicListen : les adresses d'écoute joignables de l'extérieur.
func publicListen(listen []string) []string {
	var out []string
	for _, l := range listen {
		if services.PublicAddr(l) {
			out = append(out, l)
		}
	}
	return out
}

// publicPorts : les ports sur lesquels le service écoute en public (tous s'il n'y en a aucun).
func publicPorts(h *HostService) []string {
	var out []string
	for _, l := range publicListen(h.Listen) {
		if p := services.Port(l); p != "" && !containsString(out, p) {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return h.Ports()
	}
	return out
}

// listenCheck : la commande qui montre les adresses d'écoute de ces ports.
func listenCheck(ports []string) string {
	if len(ports) == 0 {
		return ""
	}
	conds := make([]string, len(ports))
	for i, p := range ports {
		conds[i] = "sport = :" + p
	}
	if len(conds) == 1 {
		return "ss -ltn '" + conds[0] + "'"
	}
	return "ss -ltn '( " + strings.Join(conds, " or ") + " )'"
}

// firewallHint : n'ouvrir les ports qu'à une adresse, avec ufw.
func firewallHint(ports []string) string {
	allow, deny := make([]string, 0, len(ports)), make([]string, 0, len(ports))
	for _, p := range ports {
		allow = append(allow, "sudo ufw allow from <IP> to any port "+p+" proto tcp")
		deny = append(deny, "sudo ufw deny "+p+"/tcp")
	}
	return strings.Join(append(allow, deny...), " puis ")
}

// Familles de paquets (family).
const (
	famDeb = "deb"
	famRPM = "rpm"
)

// family : la famille de paquets d'un écosystème, pour les chemins et les noms d'unités.
func family(eco string) string {
	base, _, _ := strings.Cut(eco, ":")
	switch base {
	case "Debian", "Ubuntu":
		return famDeb
	case "Red Hat", "Rocky Linux", "AlmaLinux", "Fedora":
		return famRPM
	}
	return ""
}

// unitOf : l'unité systemd du service ("" : inconnue, serveur sans paquet ou distribution
// dont les noms ne sont pas connus ici).
func unitOf(h *HostService) string {
	fam := family(h.Ecosystem)
	if fam == "" || h.Package == "" {
		return ""
	}
	switch h.Name {
	case svcPostgreSQL:
		if fam == famRPM && h.Vendor && h.Branch != "" {
			return "postgresql-" + h.Branch // PGDG : une unité par branche
		}
		return "postgresql"
	case svcMySQL:
		if fam == famRPM {
			return "mysqld"
		}
		return "mysql"
	case svcMariaDB:
		return "mariadb"
	case svcMongoDB:
		return "mongod"
	case svcRedis, svcValkey:
		if fam == famDeb {
			return h.Name + "-server"
		}
		return h.Name
	case svcMemcached:
		return "memcached"
	case svcElastic, svcOpenSearch:
		return h.Name
	}
	return ""
}

// closeCommand : la commande qui lie le service à l'adresse locale, et l'étape qui l'explique.
// Pas de commande pour une instance (Incus, Proxmox : à faire dans l'invité) ni quand le
// fichier de configuration ou l'unité ne sont pas connus.
func closeCommand(h *HostService, d *report.Deploy, containers string) (cmd, step string) {
	setting := listenSetting(h.Name)
	step = "S'il ne sert qu'aux applications de cette machine : le lier à l'adresse locale (" + setting + "), puis le redémarrer : courte coupure."
	if containers != "" {
		return "", containersStep(h, containers)
	}
	if d != nil && (d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox) {
		return "", step + " À faire dans l'instance."
	}
	unit := unitOf(h)
	if unit == "" {
		return "", step
	}
	return productClose(h, setting, " && sudo systemctl restart "+unit, step)
}

// productClose : la commande propre au produit, une fois l'unité connue.
func productClose(h *HostService, setting, restart, step string) (cmd, how string) {
	switch h.Name {
	case svcPostgreSQL:
		// ALTER SYSTEM l'emporte sur postgresql.conf, où qu'il soit.
		return "sudo -u postgres psql -c \"ALTER SYSTEM SET listen_addresses = 'localhost'\"" + restart, step
	case svcMongoDB:
		// Seulement quand l'écoute est réglée dans /etc/mongod.conf : --bind_ip_all ou un autre
		// --config resteraient ouverts, la commande aurait l'air d'avoir marché.
		if l := listenLine(h); l == nil || l.File != "/etc/mongod.conf" {
			return "", step
		}
		return "sudo sed -i -E 's/^([[:space:]]*)bindIp(All)?:.*/\\1bindIp: 127.0.0.1/' /etc/mongod.conf" + restart, step
	case svcRedis, svcValkey:
		return redisClose(h, setting, restart, step)
	case svcMySQL, svcMariaDB:
		file := mysqlDropIn(h)
		lines := `[mysqld]\nbind-address = 127.0.0.1\n`
		if h.Name == svcMySQL {
			lines += `loose-mysqlx-bind-address = 127.0.0.1\n` // X Protocol (33060) : un second port
		}
		return "printf '" + lines + "' | sudo tee " + file + restart, step
	case svcMemcached:
		if family(h.Ecosystem) != famDeb {
			return "", step
		}
		return "sudo sed -i -E 's/^-l .*/-l 127.0.0.1/' /etc/memcached.conf" + restart, step
	case svcElastic, svcOpenSearch:
		return searchClose(h, restart, step)
	}
	return "", step
}

// searchClose : la ligne d'écoute lue (http.host ou network.host, à plat ou imbriquée) passe
// à 127.0.0.1. Seulement cette ligne, et seulement si c'en est encore une : un fichier modifié
// depuis l'inventaire n'est pas touché ailleurs. Seulement quand le lecteur l'a dit sans
// risque (services.ListenLocalOK) : network.host d'un nœud de cluster porte aussi le
// transport, le passer à 127.0.0.1 sortirait le nœud du cluster.
func searchClose(h *HostService, restart, step string) (cmd, how string) {
	l := listenLine(h)
	if l == nil || l.File == "" || l.Line <= 0 || l.Code != services.ListenLocalOK {
		return "", step
	}
	n := strconv.Itoa(l.Line)
	return "sudo sed -i -E '" + n + "s/^([[:space:]]*(network\\.|http\\.)?(bind_)?host:).*/\\1 127.0.0.1/' " + shellRef(l.File) + restart, step
}

// redisClose : bind ajouté en fin de fichier (la dernière directive l'emporte). Redis 7 et
// Valkey l'appliquent à chaud ; avant, le redémarrage vide un cache sans persistance.
func redisClose(h *HostService, setting, restart, step string) (cmd, how string) {
	if family(h.Ecosystem) != famDeb {
		return "", step // fichier inconnu sans lecture de la configuration
	}
	conf := "/etc/" + h.Name + "/" + h.Name + ".conf"
	if !hotBind(h) {
		// Avant Redis 7, « -::1 » (adresse facultative) n'existe pas : lu comme une adresse, il
		// empêcherait redis-server de redémarrer.
		return "printf '\\nbind 127.0.0.1\\n' | sudo tee -a " + conf + restart, step + " Le redémarrage vide un cache sans persistance (save \"\", sans AOF)."
	}
	// Retour à la ligne d'abord : un fichier qui n'en a pas à la fin collerait bind à sa dernière
	// directive, et la casserait.
	cmd = "printf '\\nbind 127.0.0.1 -::1\\n' | sudo tee -a " + conf
	return cmd + " && " + redisCLI(h) + " CONFIG SET bind '127.0.0.1 -::1'",
		"S'il ne sert qu'aux applications de cette machine : le lier à l'adresse locale (" + setting + "), à chaud, sans redémarrage. Si un mot de passe est réglé, le donner à " + h.Name + "-cli (variable REDISCLI_AUTH)."
}

// listenLine : où la configuration lue règle l'adresse d'écoute (nil : inconnu).
func listenLine(h *HostService) *report.ConfigLine {
	if h.Config == nil {
		return nil
	}
	return h.Config.Listen
}

// hotBind : bind se change à chaud (CONFIG SET), à partir de Redis 7 et pour tout Valkey.
func hotBind(h *HostService) bool {
	if h.Name == svcValkey {
		return true
	}
	major, _, _ := strings.Cut(h.Version, ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= 7
}

// containersStep : une base de l'hôte joignable par les conteneurs de la machine. La lier à
// 127.0.0.1 les couperait : ils passent par le pont (172.17.0.1, host.docker.internal) ou par
// le réseau des pods. Pas de commande toute faite : le pare-feu, ou l'adresse du pont en plus.
func containersStep(h *HostService, containers string) string {
	ports := h.Ports()
	p := "<port>"
	if len(ports) > 0 {
		p = ports[0]
	}
	nets, by := "172.16.0.0/12", "le pont Docker (172.17.0.1, host.docker.internal)"
	netsHint := " ; si des réseaux Docker sont pris ailleurs, comme dans 192.168.0.0/16 ou des default-address-pools réglés à la main, « docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' $(docker network ls -q) » donne leurs plages"
	switch containers {
	case services.EngineKube:
		nets, by, netsHint = "<réseau des pods>", "le réseau des pods", ""
	case services.EngineContainers:
		nets, by, netsHint = "<réseau des conteneurs>", "le réseau de leurs conteneurs (containerd, podman)", ""
	}
	return "Cette machine fait tourner des conteneurs : ils joignent " + h.Label + " par " + by + ", pas par 127.0.0.1. " +
		"Le lier à l'adresse locale les couperait. Fermer plutôt le port à Internet par le pare-feu en le laissant aux conteneurs " +
		"(« sudo ufw allow from " + nets + " to any port " + p + " proto tcp » puis « sudo ufw deny " + p + "/tcp »" + netsHint + "), " +
		"ou le lier à l'adresse locale et à celle du pont (" + listenSetting(h.Name) + ", plus l'adresse du pont), puis le redémarrer."
}

// mysqlDropIn : un fichier de configuration lu après ceux de la distribution.
func mysqlDropIn(h *HostService) string {
	switch {
	case family(h.Ecosystem) == famRPM:
		return "/etc/my.cnf.d/99-argonis-local.cnf"
	case h.Name == svcMariaDB:
		return "/etc/mysql/mariadb.conf.d/99-argonis-local.cnf"
	}
	return "/etc/mysql/mysql.conf.d/99-argonis-local.cnf"
}

// listenSetting : le réglage d'écoute du produit, tel qu'on l'écrit.
func listenSetting(name string) string {
	switch name {
	case svcPostgreSQL:
		return "listen_addresses = 'localhost'"
	case svcMongoDB:
		return "net.bindIp: 127.0.0.1"
	case svcRedis, svcValkey:
		return "bind 127.0.0.1"
	case svcMySQL, svcMariaDB:
		return "bind-address = 127.0.0.1"
	case svcMemcached:
		return "-l 127.0.0.1"
	case svcElastic, svcOpenSearch:
		// http.host d'abord : c'est lui que le paquet deb de la 8 ouvre (http.host: 0.0.0.0). Le
		// port de transport (9300) reste aux autres nœuds d'un cluster.
		return "http.host: 127.0.0.1 dans " + name + ".yml, network.host aussi hors d'un cluster"
	}
	return "adresse d'écoute 127.0.0.1"
}

// Produits du catalogue que les gestes des bases nomment (services.Catalog).
const (
	svcPostgreSQL = "postgresql"
	svcMySQL      = "mysql"
	svcMariaDB    = "mariadb"
	svcMongoDB    = "mongodb"
	svcRedis      = "redis"
	svcValkey     = "valkey"
	svcMemcached  = "memcached"
	svcElastic    = "elasticsearch"
	svcOpenSearch = "opensearch"
)

// listenWhere : « (réglé dans F, ligne N) », quand la configuration lue dit où est l'adresse d'écoute.
func listenWhere(h *HostService) string {
	if h.Config == nil || h.Config.Listen == nil || h.Config.Listen.File == "" {
		return ""
	}
	l := h.Config.Listen
	return " (réglé dans " + l.File + ", ligne " + strconv.Itoa(l.Line) + ")"
}
