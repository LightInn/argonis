package intrusion

import (
	"cmp"
	"strings"
	"time"
)

// NotMe dit quoi faire quand un signal n'est pas le fait de l'utilisateur, en trois étapes
// concrètes : couper l'accès (selon ce qui a changé), garder les traces, chercher jusqu'où.
// check, key, path et pkg sont ceux du signal ; since, sa première apparition.
func NotMe(check, key, path, pkg, change string, since time.Time) []string {
	date := since.UTC().Format("2006-01-02 15:04") + " UTC"
	traces := cmp.Or(path, "les fichiers en cause")
	return []string{
		cutAccess(check, key, path, pkg, change),
		"Gardez les traces avant de nettoyer : copiez " + traces + " et le journal depuis le " + date +
			` (journalctl --since "` + date + `" > /root/traces.log), sur une autre machine si possible.`,
		`Cherchez jusqu'où : les connexions SSH depuis cette date (journalctl -u ssh -u sshd --since "` + date +
			`"), les autres signaux de la machine et du parc. Si root a pu être atteint, ne nettoyez pas : réinstallez la machine depuis une source sûre et changez les mots de passe et clés qu'elle détenait.`,
	}
}

const quarantine = "mkdir -p /root/quarantaine && mv "

// kindGroup : le début de la clé d'un groupe (group:sudo).
const kindGroup = "group"

// cutAccess : la première étape, propre à ce qui a changé.
func cutAccess(check, key, path, pkg, change string) string {
	a := access{key: key, path: path, pkg: pkg}
	a.kind, a.name, _ = strings.Cut(key, ":")
	if a.path == "" && strings.HasPrefix(a.name, "/") { // règles : la clé porte le chemin
		a.path = a.name
	}
	if change == "removed" {
		return a.restore()
	}
	if f, ok := cutters[check]; ok {
		if s := f(a); s != "" {
			return s
		}
	}
	return "Remettez l'élément dans l'état de la référence (voir « avant ») ; pour un fichier, " + quarantine + cmp.Or(a.path, "<fichier>") + " /root/quarantaine/."
}

// access : un signal vu par ce qu'il faut couper. kind et name : la clé, coupée au premier
// deux-points (« user » et « mallory » pour user:mallory).
type access struct{ key, kind, name, path, pkg string }

func (a access) restore() string {
	if a.path != "" && a.pkg != "" {
		return "Remettez " + a.path + " tel que le livre le paquet " + a.pkg + " (apt install --reinstall -o Dpkg::Options::=--force-confmiss " + a.pkg +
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
		if a.kind == kindGroup {
			return "Retirez du groupe " + a.name + " les membres que vous n'y avez pas mis (gpasswd -d <membre> " + a.name + ") : le groupe leur donne ses droits."
		}
		return "Verrouillez le compte " + a.name + " sans le supprimer (usermod -L -e 1 " + a.name + ") et fermez ses sessions (loginctl terminate-user " + a.name + ")."
	},
	checkSudoers: func(a access) string {
		return "Ouvrez " + a.path + " avec visudo -f " + a.path + " et retirez la règle que vous n'avez pas écrite : elle donne des droits root."
	},
	"cron": func(a access) string {
		return "Neutralisez la tâche sans l'exécuter : " + quarantine + a.path + " /root/quarantaine/."
	},
	checkSystemd: func(a access) string {
		unit := a.name[strings.LastIndex(a.name, "/")+1:]
		return "Arrêtez et désactivez l'unité (systemctl disable --now " + unit + "), puis " + quarantine + cmp.Or(a.path, "/etc/systemd/system/"+unit) +
			" /root/quarantaine/ et systemctl daemon-reload."
	},
	checkPreload: func(access) string {
		return "Neutralisez /etc/ld.so.preload (" + quarantine + "/etc/ld.so.preload /root/quarantaine/) : chaque programme lancé charge la bibliothèque qu'il cite. Redémarrez ensuite les services."
	},
	"demarrage": func(a access) string {
		if a.pkg != "" {
			return "Remettez " + a.path + " tel que le livre le paquet " + a.pkg + " : " + quarantine + a.path + " /root/quarantaine/, puis apt install --reinstall -o Dpkg::Options::=--force-confmiss " + a.pkg + "."
		}
		return "Remettez " + a.path + " dans son état d'avant depuis votre sauvegarde ; à défaut, " + quarantine + a.path + " /root/quarantaine/ s'il n'est pas indispensable au démarrage."
	},
	checkPorts: func(a access) string {
		port := a.key[strings.LastIndex(a.key, ":")+1:]
		return "Trouvez le programme qui écoute (ss -lntup 'sport = :" + port + "'), arrêtez-le, et bloquez le port " + port + " au pare-feu le temps de comprendre."
	},
	checkSSHLogins: func(a access) string {
		user, ip, ok := strings.Cut(a.name, "@")
		if a.kind == "sshroot" {
			user, ip, ok = rootUser, a.name, true
		}
		if !ok {
			return ""
		}
		return "Coupez l'accès : bloquez " + ip + " au pare-feu (ufw deny from " + ip + ") et verrouillez le compte " + user + " (usermod -L " + user + ") le temps de comprendre."
	},
}

// Undo : comment revenir à la référence, avec la commande (la première étape de NotMe).
func Undo(check, key, path, pkg, change string) string {
	return cutAccess(check, key, path, pkg, change)
}

// Verify : la commande qui montre, sur la machine, l'élément d'un signal ou d'une ligne à relire.
func Verify(check, key, path, pkg string) string {
	kind, name, _ := strings.Cut(key, ":")
	switch check {
	case checkAccounts:
		if kind == kindGroup {
			return "getent group " + name
		}
		return "getent passwd " + name + " && passwd -S " + name + " && last -n 5 " + name
	case checkSSHKeys:
		return "ssh-keygen -lf " + path
	case checkSystemd:
		unit := name[strings.LastIndex(name, "/")+1:]
		return "systemctl cat " + unit + " && systemctl status " + unit
	case checkPorts:
		return "ss -lntup 'sport = :" + key[strings.LastIndex(key, ":")+1:] + "'"
	case checkSSHLogins:
		_, ip, _ := strings.Cut(name, "@")
		return "journalctl -u ssh -u sshd -g 'from " + cmp.Or(ip, name) + " '"
	case checkPreload:
		return "cat /etc/ld.so.preload"
	}
	if pkg != "" {
		return "dpkg --verify " + pkg + " && cat " + path
	}
	if path != "" {
		return "ls -l " + path + " && cat " + path
	}
	return ""
}

// IfNotMine : pour une ligne à relire avant de valider, que faire si elle n'est pas de
// l'utilisateur, en une phrase courte avec sa commande.
func IfNotMine(check, key, path string) string {
	kind, name, _ := strings.Cut(key, ":")
	switch {
	case key == "user:"+rootUser:
		return "verrouillez son mot de passe (passwd -l root) ; sudo et les clés SSH restent"
	case check == checkAccounts && kind == kindGroup:
		return "retirez le membre que vous n'y avez pas mis (gpasswd -d <compte> " + name + ")"
	case check == checkAccounts:
		return "verrouillez-le sans le supprimer (usermod -L -e 1 " + name + ")"
	case check == checkSSHKeys:
		return "retirez sa ligne de " + path + " (ssh-keygen -lf " + path + " donne l'empreinte de chaque ligne)"
	case check == checkPorts:
		return "trouvez le programme qui écoute (ss -lntup 'sport = :" + key[strings.LastIndex(key, ":")+1:] + "') et arrêtez-le"
	case check == checkSSHLogins:
		user, ip, _ := strings.Cut(name, "@")
		return "bloquez " + ip + " (ufw deny from " + ip + ") et changez les clés de " + user
	case path != "":
		// Fichiers : le conseil propre au contrôle (visudo pour sudoers, le paquet s'il y en a un).
		u := cutAccess(check, key, path, "", "added")
		return strings.ToLower(u[:1]) + u[1:]
	}
	return ""
}
