package intrusion

import (
	"cmp"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/shell"
)

// On : où lancer les commandes d'un remède. Vide : sur la machine elle-même ; sinon le début de
// commande qui l'atteint depuis son hôte (« incus exec web1 », « pct exec 101 ») : une instance
// se pilote de là, et un « usermod -L » lancé là où l'on lit la page toucherait l'hôte.
type On string

// Run : la commande c, lancée là où il faut. Pour un invité, toujours par sh -c '…' : le shell
// de l'hôte, qui lance la commande, ne lit rien de ce qu'elle contient (un « $(…) » dans un nom
// choisi dans l'invité s'y exécuterait, en root, hors de l'invité) ; elle s'exécute en entier
// dans l'invité. c ne contient jamais d'apostrophe ni de barre oblique inverse (voir w) :
// l'enveloppe se lit de la même façon par sh, bash, zsh et fish, le shell de qui la colle.
func (on On) Run(c string) string { return on.run(c) }

func (on On) run(c string) string {
	if on == "" {
		return c
	}
	return string(on) + " -- sh -c " + shell.Word(c)
}

// placeholders : ce qu'une phrase générique laisse à remplir, écrit tel quel.
var placeholders = map[string]bool{"<membre>": true, "<compte>": true, "<fichier>": true, "<nom>": true}

// Gabarits d'une valeur qui ne s'écrit pas telle quelle dans une commande : la phrase la nomme,
// l'utilisateur la recopie depuis la page.
const (
	phPath    = "<chemin exact>"
	phAccount = "<compte exact>"
	phGroup   = "<groupe exact>"
	phUnit    = "<unité exacte>"
	phAddr    = "<adresse exacte>"
	phPackage = "<paquet exact>"
)

// w : une valeur lue sur la machine (chemin, compte, unité, adresse), écrite telle quelle si
// aucun shell ne l'interprète (shell.Plain), sinon remplacée par son gabarit ph. Jamais entre
// apostrophes : fish ne lit pas une apostrophe échappée comme sh, et un nom qui en aurait
// besoin est déjà suspect.
func w(s, ph string) string {
	if placeholders[s] || shell.Plain(s) {
		return s
	}
	return ph
}

// portFilter : le filtre de ss pour ce port, entre guillemets (lus de la même façon par sh et
// fish : il n'y a que des chiffres dedans).
func portFilter(key string) string {
	port := key[strings.LastIndex(key, ":")+1:]
	if port == "" || strings.Trim(port, "0123456789") != "" {
		port = "<port>"
	}
	return `"sport = :` + port + `"`
}

// NotMe dit quoi faire quand un signal n'est pas le fait de l'utilisateur, en trois étapes
// concrètes : couper l'accès (selon ce qui a changé), garder les traces, chercher jusqu'où.
// check, key, path et pkg sont ceux du signal ; program, pour un port, le programme qui
// l'écoute (vide : inconnu) ; since, sa première apparition.
func NotMe(check, key, path, pkg, program, change string, since time.Time) []string {
	return On("").NotMe(check, key, path, pkg, program, change, since)
}

// NotMe : comme la fonction NotMe, les commandes lancées par on.
func (on On) NotMe(check, key, path, pkg, program, change string, since time.Time) []string {
	date := since.UTC().Format("2006-01-02 15:04") + " UTC"
	traces := cmp.Or(path, "les fichiers en cause")
	return []string{
		on.cutAccess(check, key, path, pkg, program, change),
		"Gardez les traces avant de nettoyer : copiez " + traces + " et le journal depuis le " + date +
			" (" + on.run(`journalctl --since "`+date+`" > /root/traces.log`) + "), sur une autre machine si possible.",
		"Cherchez jusqu'où : les connexions SSH depuis cette date (" + on.run(`journalctl -u ssh -u sshd --since "`+date+`"`) +
			"), les autres signaux de la machine et du parc. Si root a pu être atteint, ne nettoyez pas : réinstallez la machine depuis une source sûre et changez les mots de passe et clés qu'elle détenait.",
	}
}

// block : la commande qui coupe une adresse, avec nft, présent sur Debian 12 et 13 (ufw n'y est
// pas installé d'office ; s'il gère le pare-feu, sa commande est dite à côté). La chaîne est
// prise avant la traduction d'adresses de Docker : un port publié est coupé aussi. Rien n'est
// gardé au redémarrage : c'est le temps de comprendre.
func (on On) block(ip string) string {
	return on.blockCmd(ip) + ", ou " + on.run("ufw deny from "+w(ip, phAddr)) + " si ufw gère le pare-feu"
}

// blockCmd : la commande nft de block.
func (on On) blockCmd(ip string) string {
	family := "ip"
	if strings.Contains(ip, ":") {
		family = "ip6"
	}
	return on.run("nft add table inet argonis && nft add chain inet argonis bloque \"{ type filter hook prerouting priority -150 ; }\" && nft add rule inet argonis bloque " +
		family + " saddr " + w(ip, phAddr) + " drop")
}

// quarantine : la commande qui met un fichier de côté sans l'exécuter ni l'effacer.
func (on On) quarantine(path string) string {
	return on.run("mkdir -p /root/quarantaine && mv " + w(path, phPath) + " /root/quarantaine/")
}

// kindGroup : le début de la clé d'un groupe (group:sudo).
const kindGroup = "group"

// cutAccess : la première étape, propre à ce qui a changé.
func (on On) cutAccess(check, key, path, pkg, program, change string) string {
	a := access{key: key, path: path, pkg: pkg, program: program, on: on}
	a.kind, a.name, _ = strings.Cut(key, ":")
	if a.path == "" && strings.HasPrefix(a.name, "/") { // règles : la clé porte le chemin
		a.path = a.name
	}
	switch {
	case change == "removed":
		return a.restore()
	case a.kind == keyUnreadable:
		return "Mettez de côté ce fichier qu'Argonis ne peut pas lire (" + on.quarantine(a.path) +
			") : un lien en boucle ou un fichier énorme n'a rien à faire là, et ce qu'il contient échappait au contrôle."
	}
	if f, ok := cutters[check]; ok {
		if s := f(a); s != "" {
			return s
		}
	}
	return "Remettez l'élément dans l'état de la référence (voir « avant ») ; pour un fichier, " + on.quarantine(cmp.Or(a.path, "<fichier>")) + "."
}

// access : un signal vu par ce qu'il faut couper. kind et name : la clé, coupée au premier
// deux-points (« user » et « mallory » pour user:mallory). program : pour un port, le programme
// qui l'écoute. on : où lancer les commandes.
type access struct {
	key, kind, name, path, pkg, program string
	on                                  On
}

func (a access) reinstall() string {
	return a.on.run("apt install --reinstall -o Dpkg::Options::=--force-confmiss " + w(a.pkg, phPackage))
}

func (a access) restore() string {
	if a.path != "" && a.pkg != "" {
		return "Remettez " + a.path + " tel que le livre le paquet " + a.pkg + " (" + a.reinstall() +
			") : une disparition peut effacer une trace ou couper une protection."
	}
	return "Remettez l'élément tel qu'il était (voir « avant ») depuis votre sauvegarde : une disparition peut effacer une trace ou couper une protection."
}

// cutters : la première étape de « ce n'est pas moi », par contrôle.
var cutters = map[string]func(access) string{
	checkSSHKeys: func(a access) string {
		user, _, _ := strings.Cut(a.name, ":")
		return "Retirez la clé du fichier authorized_keys de " + user + " (sa ligne se repère à son commentaire) : elle ouvre une session de " + user +
			" sans mot de passe. Relisez aussi les autres fichiers authorized_keys de la machine."
	},
	checkAccounts: func(a access) string {
		switch a.kind {
		case kindGroup:
			return "Retirez du groupe " + a.name + " les membres que vous n'y avez pas mis (" + a.on.run("gpasswd -d <membre> "+w(a.name, phGroup)) + ") : le groupe leur donne ses droits."
		case "shell", "syspw":
			// Un compte de service (postgres) : son service, ses tâches cron, sudo -u et su depuis
			// root doivent continuer de marcher. Une expiration (usermod -e 1) les casserait.
			n := w(a.name, phAccount)
			return "Fermez les connexions au compte " + a.name + " sans toucher au service qui l'utilise : verrouillez son mot de passe (" + a.on.run("passwd -l "+n) +
				") et relisez ses clés SSH (" + a.on.run("cat ~"+n+"/.ssh/authorized_keys") + "). Le service, sudo -u " + a.name + " et su depuis root continuent de marcher."
		}
		return "Verrouillez le compte " + a.name + " sans le supprimer (" + a.on.run("usermod -L -e 1 "+w(a.name, phAccount)) + ") et fermez ses sessions (" + a.on.run("loginctl terminate-user "+w(a.name, phAccount)) + ")."
	},
	checkSudoers: func(a access) string {
		return "Ouvrez " + a.path + " avec visudo (" + a.on.run("visudo -f "+w(a.path, phPath)) + ") et retirez la règle que vous n'avez pas écrite : elle donne des droits root."
	},
	"cron": func(a access) string {
		return "Neutralisez la tâche sans l'exécuter : " + a.on.quarantine(a.path) + "."
	},
	checkSystemd: func(a access) string {
		unit := a.name[strings.LastIndex(a.name, "/")+1:]
		return "Arrêtez et désactivez l'unité (" + a.on.run("systemctl disable --now "+w(unit, phUnit)) + "), puis " + a.on.quarantine(cmp.Or(a.path, "/etc/systemd/system/"+unit)) +
			" et " + a.on.run("systemctl daemon-reload") + "."
	},
	checkPreload: func(a access) string {
		return "Neutralisez /etc/ld.so.preload (" + a.on.quarantine("/etc/ld.so.preload") + ") : chaque programme lancé charge la bibliothèque qu'il cite. Redémarrez ensuite les services."
	},
	"demarrage": func(a access) string {
		if a.pkg != "" {
			return "Remettez " + a.path + " tel que le livre le paquet " + a.pkg + " : " + a.on.quarantine(a.path) + ", puis " + a.reinstall() + "."
		}
		return "Remettez " + a.path + " dans son état d'avant depuis votre sauvegarde ; à défaut, " + a.on.quarantine(a.path) + " s'il n'est pas indispensable au démarrage."
	},
	checkPorts: func(a access) string {
		port := a.key[strings.LastIndex(a.key, ":")+1:]
		block := " et bloquez le port " + port + " au pare-feu le temps de comprendre."
		if s := a.on.stopProgram(a.key, a.program); s != "" {
			return strings.ToUpper(s[:1]) + s[1:] + "," + block
		}
		return "Trouvez le programme qui écoute (" + a.on.run("ss -lntup "+portFilter(a.key)) + "), arrêtez-le," + block
	},
	checkSSHLogins: func(a access) string {
		user, ip, ok := strings.Cut(a.name, "@")
		if a.kind == "sshroot" {
			user, ip, ok = rootUser, a.name, true
			if a.path != "" {
				// Une clé autorisée a suivi le mot de passe depuis la même adresse : la mise en
				// service, ou quelqu'un qui a eu le mot de passe et posé sa clé. Rien ne les
				// distingue : les deux voies, celle de l'intrus d'abord, qui ne garde pas la clé.
				closePw := "fermez la connexion par mot de passe : dans /etc/ssh/sshd_config, PasswordAuthentication no et PermitRootLogin prohibit-password, puis " +
					a.on.run("systemctl reload ssh") + " ; verrouillez le mot de passe de root (" + a.on.run("passwd -l root") + ")"
				return "Ce n'est pas vous : cette clé a pu être posée par l'intrus. Retirez sa ligne de " + a.path + " (" +
					a.on.run("ssh-keygen -lf "+w(a.path, phPath)) + " donne l'empreinte de chaque ligne, à comparer à celle du signal), puis coupez l'accès : bloquez " +
					ip + " au pare-feu (" + a.on.block(ip) + ") et " + closePw +
					". C'est vous (dépôt de votre clé à l'installation) : " + closePw + " ; les clés et sudo restent."
			}
		}
		if !ok {
			return ""
		}
		return "Coupez l'accès : bloquez " + ip + " au pare-feu (" + a.on.block(ip) + ") et verrouillez le compte " + user + " (" + a.on.run("usermod -L "+w(user, phAccount)) + ") le temps de comprendre."
	},
}

// Undo : comment revenir à la référence, avec la commande (la première étape de NotMe).
func Undo(check, key, path, pkg, program, change string) string {
	return On("").Undo(check, key, path, pkg, program, change)
}

// Undo : comme la fonction Undo, les commandes lancées par on.
func (on On) Undo(check, key, path, pkg, program, change string) string {
	return on.cutAccess(check, key, path, pkg, program, change)
}

// Verify : la commande qui montre, sur la machine, l'élément d'un signal ou d'une ligne à relire.
func Verify(check, key, path, pkg string) string { return On("").Verify(check, key, path, pkg) }

// Verify : comme la fonction Verify, lancée par on.
func (on On) Verify(check, key, path, pkg string) string {
	if c := verify(check, key, path, pkg); c != "" {
		return on.run(c)
	}
	return ""
}

func verify(check, key, path, pkg string) string {
	kind, name, _ := strings.Cut(key, ":")
	if kind == keyUnreadable {
		// Ni cat ni systemctl : un fichier de plusieurs Go, ou une boucle, que stat -L décrit.
		p := cmp.Or(path, name)
		return "ls -l " + w(p, phPath) + " && stat -L " + w(p, phPath)
	}
	switch check {
	case checkAccounts:
		if kind == kindGroup {
			return "getent group " + w(name, phGroup)
		}
		// Ni last ni lastlog : Debian 13 n'a plus wtmp. Le journal garde les connexions SSH et
		// les sessions ouvertes à la main (su, sudo, login) du compte, sur Debian 12 comme 13.
		// Deux lectures : sur une seule, les sessions de cron (sysstat, e2scrub… pour root)
		// rempliraient les cinq lignes. « ; » et non « && » : journalctl rend 1 sans résultat.
		n := w(name, phAccount)
		return "getent passwd " + n + " && passwd -S " + n + " && " + journalVerify("Accepted [^ ]+ for "+n+" from") +
			" ; " + journalVerify(sessionsOpened+n+"[( ]")
	case checkSSHKeys:
		return "ssh-keygen -lf " + w(path, phPath)
	case checkSystemd:
		unit := name[strings.LastIndex(name, "/")+1:]
		return "systemctl cat " + w(unit, phUnit) + " && systemctl status " + w(unit, phUnit)
	case checkPorts:
		return "ss -lntup " + portFilter(key)
	case checkSSHLogins:
		// Le filtre exact des connexions du signal, ancré comme le contrôle : un nom
		// d'utilisateur refusé qui contiendrait le même texte n'est pas montré.
		user, ip, ok := strings.Cut(name, "@")
		if kind == "sshroot" || !ok {
			user, ip = rootUser, name
		}
		return `journalctl -u ssh -u sshd -u "sshd@*" -g "^Accepted .* for ` + w(user, phAccount) + ` from ` + w(ip, phAddr) + ` port "`
	case checkPreload:
		return "cat /etc/ld.so.preload"
	}
	if pkg != "" {
		return "dpkg --verify " + w(pkg, phPackage) + " && cat " + w(path, phPath)
	}
	if path != "" {
		return "ls -l " + w(path, phPath) + " && cat " + w(path, phPath)
	}
	return ""
}

// IfNotMine : pour une ligne à relire avant de valider, que faire si elle n'est pas de
// l'utilisateur, en une phrase courte avec sa commande. program : pour un port, le programme
// qui l'écoute (vide : inconnu).
func IfNotMine(check, key, path, program string) string {
	return On("").IfNotMine(check, key, path, program)
}

// IfNotMine : comme la fonction IfNotMine, les commandes lancées par on.
func (on On) IfNotMine(check, key, path, program string) string {
	kind, name, _ := strings.Cut(key, ":")
	switch {
	case key == "user:"+rootUser:
		return "verrouillez son mot de passe (" + on.run("passwd -l root") + ") ; sudo et les clés SSH restent"
	case check == checkAccounts && kind == kindGroup:
		return "retirez le membre que vous n'y avez pas mis (" + on.run("gpasswd -d <compte> "+w(name, phGroup)) + ")"
	case check == checkAccounts:
		return "verrouillez-le sans le supprimer (" + on.run("usermod -L -e 1 "+w(name, phAccount)) + ")"
	case check == checkSSHKeys:
		return "retirez sa ligne de " + path + " (" + on.run("ssh-keygen -lf "+w(path, phPath)) + " donne l'empreinte de chaque ligne)"
	case check == checkPorts:
		if s := on.stopProgram(key, program); s != "" {
			return s
		}
		return "trouvez le programme qui écoute (" + on.run("ss -lntup "+portFilter(key)) + ") et arrêtez-le"
	case check == checkSSHLogins:
		user, ip, _ := strings.Cut(name, "@")
		return "bloquez " + ip + " (" + on.block(ip) + ") et changez les clés de " + user
	case path != "":
		// Fichiers : le conseil propre au contrôle (visudo pour sudoers, le paquet s'il y en a un).
		u := on.cutAccess(check, key, path, "", "", "added")
		return strings.ToLower(u[:1]) + u[1:]
	}
	return ""
}

// Gabarits des noms d'un programme qui ne s'écrivent pas tels quels dans une commande.
const (
	phContainer = "<conteneur exact>"
	phPod       = "<pod exact>"
)

// stopProgram : comment arrêter le programme qui écoute sur le port de key, avec sa commande,
// en minuscule (« arrêtez le conteneur web1 (docker stop web1) ») ; "" si program ne dit rien.
// instance : une unité qu'une commande peut viser, pas un modèle sans instance (« getty@.service »).
func instance(unit string) bool {
	return !strings.HasSuffix(unit, "@.service")
}

func (on On) stopProgram(key, program string) string {
	p := parseProgram(program)
	switch {
	case p.name == "":
		return ""
	case p.container != "":
		return "arrêtez le conteneur " + p.container + " (" + on.run("docker stop "+w(p.container, phContainer)) + ")"
	case p.pod != "":
		ns, name, _ := strings.Cut(p.pod, "/")
		return "retirez ce qui lance le pod " + p.pod + " (" + on.run("kubectl -n "+w(ns, phPod)+" describe pod "+w(name, phPod)) + " dit qui le contrôle)"
	case p.socket:
		return "arrêtez l'unité socket qui l'ouvre (" + on.run("systemctl list-sockets") + " la nomme), puis désactivez-la"
	case p.userUnit != "" && p.account != "" && instance(p.userUnit):
		// Une unité d'un compte, qu'il nomme comme il veut (« ssh.service ») : la commande vise
		// la sienne, jamais celle du système du même nom.
		return "arrêtez " + p.name + " et désactivez le service utilisateur " + p.userUnit + " de " + p.account + " (" +
			on.run("systemctl --user -M "+w(p.account, phAccount)+"@ disable --now "+w(p.userUnit, phUnit)) + "), pas l'unité du système qui porte ce nom"
	case p.unit != "" && instance(p.unit):
		return "arrêtez " + p.name + " et désactivez son unité (" + on.run("systemctl disable --now "+w(p.unit, phUnit)) + ")"
	}
	return "arrêtez " + p.name + " (" + on.run("ss -lntup "+portFilter(key)) + " donne son PID)"
}

// sessionsOpened : le début du motif des sessions ouvertes à la main (pam_unix de su, sudo,
// login, runuser), sans celles de cron ni de sshd (ses connexions sont lues à part). Sans
// barre oblique inverse ni « ! », que bash interactif développerait.
const sessionsOpened = "[(](su|su-l|sudo|sudo-i|login|runuser|runuser-l)[:]session[)]: session opened for user "

// journalVerify : les cinq dernières lignes du journal sur 30 jours qui suivent le motif.
func journalVerify(pattern string) string {
	return `journalctl --since -30d --no-pager -n 5 -g "` + pattern + `"`
}
