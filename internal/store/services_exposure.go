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
}

// covers : le constat est celui de la base exposée (un paquet de son service, ou le conteneur).
func (e exposure) covers(sn *snapshot, f *Finding) bool {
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
		for i := range sn.targets {
			t := &sn.targets[i]
			hs := sn.services[t.ID]
			for j := range hs {
				if h := &hs[j]; openDB(h) {
					sn.open[t.ID] = append(sn.open[t.ID], exposure{key: ActExpose + "|" + t.ID + "|" + h.Name + "|" + h.Package, t: t, svc: h})
				}
			}
		}
		sn.containerDBs(sn.open)
	})
	return sn.open
}

// mitigateKeyOf : le geste d'un constat exploité sans correctif sur une cible exposée :
// réduire l'exposition de la cible, ou fermer la base exposée qui le porte (un geste, pas deux).
func (sn *snapshot) mitigateKeyOf(f *Finding) string {
	for _, e := range sn.openDBs()[f.TargetID] {
		if e.covers(sn, f) {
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
			if e.svc != nil {
				eco = e.svc.Ecosystem
				ecos[eco] = true
			} else {
				project = cmp.Or(t.Project, t.CoolifyProject, t.Name) // comme projectOf
			}
			acc[e.key] = &actAcc{
				a: Action{
					ID: e.key, Kind: ActExpose, Project: project, Ecosystem: eco, Deploy: t.Deploy,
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
)

// headline marque urgents les gestes de tête : base ouverte sur Internet, base en fin de support.
func headline(a *Action) {
	switch {
	case a.Kind == ActExpose:
		a.Urgent, a.Priority = true, max(a.Priority, prioExposed)
	case a.Kind == ActService && a.Service != nil && a.Service.Migrate && dbCategory(a.Service.Name):
		a.Urgent, a.Priority = true, max(a.Priority, prioEnded)
	}
}

// headRank : l'ordre des gestes de tête parmi les urgents (le plus haut d'abord).
func headRank(a *Action) int {
	switch {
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
		if x.exp != nil {
			return containerExposeSteps(a, x.exp)
		}
		return nil, ""
	}
	ports := h.Ports()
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
			"Argonis ne voit pas le pare-feu : s'il filtre déjà ce port, la vérification depuis une autre machine le dira.",
		noteOpenDB)
	steps = append(steps, riskSteps(rs)...)
	cmd, how := closeCommand(h, a.Deploy)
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
	}
	return ""
}

// closeCommand : la commande qui lie le service à l'adresse locale, et l'étape qui l'explique.
// Pas de commande pour une instance (Incus, Proxmox : à faire dans l'invité) ni quand le
// fichier de configuration ou l'unité ne sont pas connus.
func closeCommand(h *HostService, d *report.Deploy) (cmd, step string) {
	setting := listenSetting(h.Name)
	step = "S'il ne sert qu'aux applications de cette machine : le lier à l'adresse locale (" + setting + "), puis le redémarrer : courte coupure."
	if d != nil && (d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox) {
		return "", step + " À faire dans l'instance."
	}
	unit := unitOf(h)
	if unit == "" {
		return "", step
	}
	restart := " && sudo systemctl restart " + unit
	file := ""
	switch h.Name {
	case svcPostgreSQL:
		// ALTER SYSTEM l'emporte sur postgresql.conf, où qu'il soit.
		return "sudo -u postgres psql -c \"ALTER SYSTEM SET listen_addresses = 'localhost'\"" + restart, step
	case svcMongoDB:
		return "sudo sed -i -E 's/^([[:space:]]*)bindIp(All)?:.*/\\1bindIp: 127.0.0.1/' /etc/mongod.conf" + restart, step
	case svcRedis, svcValkey:
		if family(h.Ecosystem) == famDeb {
			file = "/etc/" + h.Name + "/" + h.Name + ".conf"
		}
		if file == "" {
			return "", step
		}
		// La dernière directive bind l'emporte : l'ajouter en fin de fichier suffit.
		return "echo 'bind 127.0.0.1' | sudo tee -a " + file + restart, step
	case svcMySQL, svcMariaDB:
		file = mysqlDropIn(h)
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
	}
	return "", step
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
)

// listenWhere : « (réglé dans F, ligne N) », quand la configuration lue dit où est l'adresse d'écoute.
func listenWhere(h *HostService) string {
	if h.Config == nil || h.Config.Listen == nil || h.Config.Listen.File == "" {
		return ""
	}
	l := h.Config.Listen
	return " (réglé dans " + l.File + ", ligne " + strconv.Itoa(l.Line) + ")"
}
