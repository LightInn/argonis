package intrusion

import (
	"slices"
	"strconv"
	"strings"
)

// Lots : sur un serveur déjà rempli, la référence à relire compte des centaines d'éléments. Ils
// se valident par famille (un lot), d'un clic, sans exiger qu'ils se suivent : les ports
// publiés par Docker, les connexions SSH d'un même compte, les fichiers de paquets modifiés, les
// fichiers écrits sur place dans un même dossier, les groupes sans membre ni droit, et ce qui est
// démontrablement d'origine. Ce qui donne un accès (clé SSH, sudoers, compte, groupe qui a des
// membres, PAM, réglages de sshd) et n'est pas d'origine reste hors lot : il se relit seul. Un
// port ouvert à tout le réseau qu'aucun conteneur ne publie aussi.
//
// Le lot se lit sur ce que le contrôle a dit de l'élément (sa raison) : les phrases ci-dessous
// sont celles qu'écrivent les contrôles, une seule fois.
const (
	reasonWritten    = "aucun paquet ne l'a livré tel quel"
	reasonModified   = ", modifié depuis son installation"
	reasonUnknown    = "origine inconnue : "
	reasonDocker     = "publié par Docker pour le conteneur "
	reasonEmptyGroup = "groupe d'utilisateurs"
)

// Identifiants des lots. Ceux qui finissent par « : » sont suivis d'un compte ou d'un dossier.
const (
	LotOrigin      = "origine"          // démontrablement d'origine
	LotSinglePfx   = "seul:"            // hors lot : « seul:<contrôle>:<clé> »
	lotDocker      = "ports-docker"     // ports qu'un conteneur publie
	lotSSH         = "ssh:"             // connexions SSH d'un compte
	lotModified    = "paquets-modifies" // fichiers de paquets modifiés depuis leur installation
	lotWritten     = "ecrits:"          // fichiers qu'aucun paquet n'a livrés, par dossier
	lotUnknown     = "inconnus:"        // fichiers sans base de paquets lisible, par dossier
	lotEmptyGroups = "groupes-vides"    // groupes sans membre ni droit
)

// LotOf donne le lot d'un élément à relire et ce qui l'y distingue (conteneur, adresse, fichier,
// groupe), de quoi dire le lot en une ligne. Hors lot, l'identifiant est « seul:<contrôle>:<clé> »
// (pour un port : « seul:ports:tcp:22 », IPv4 et IPv6 ensemble).
func LotOf(check, key, path, reason string, expected bool) (id, part string) {
	if expected {
		return LotOrigin, ""
	}
	single := LotSinglePfx + check + ":" + key
	kind, name, _ := strings.Cut(key, ":")
	switch {
	case check == checkSSHLogins:
		user, ip, ok := strings.Cut(name, "@")
		if !ok {
			return single, ""
		}
		return lotSSH + user, ip
	case check == checkPorts:
		c, ok := cutBetween(reason, reasonDocker, " (")
		if !ok {
			// Hors lot, mais un même port en IPv4 et en IPv6 se relit d'une ligne.
			return LotSinglePfx + check + ":" + strings.TrimSuffix(kind, "6") + ":" + key[strings.LastIndex(key, ":")+1:], ""
		}
		return lotDocker, c
	case check == checkAccounts:
		if kind == kindGroup && strings.HasPrefix(reason, reasonEmptyGroup) && strings.Contains(reason, " sans membre,") {
			return lotEmptyGroups, name
		}
		return single, ""
	case path == "" || givesAccess(check, path):
		return single, ""
	case strings.HasSuffix(reason, reasonModified):
		return lotModified, path
	case strings.HasPrefix(reason, reasonWritten):
		return lotWritten + dirOf(path), baseName(path)
	case strings.HasPrefix(reason, reasonUnknown):
		return lotUnknown + dirOf(path), baseName(path)
	}
	return single, ""
}

// givesAccess : un fichier qui ouvre un accès à la machine (clés SSH, sudoers, PAM, réglages
// de sshd) se relit seul, quelle que soit son origine présumée.
func givesAccess(check, path string) bool {
	return check == checkSSHKeys || check == checkSudoers || strings.HasPrefix(path, "/etc/pam.d/") ||
		path == "/etc/ssh/sshd_config" || strings.HasPrefix(path, "/etc/ssh/sshd_config.d/")
}

// TakesOver : un ajout qui donne la main sur la machine, une clé SSH sur root ou un nouveau
// compte. Son alerte part en priorité la plus haute.
func TakesOver(check, key string) bool {
	return (check == checkSSHKeys && strings.HasPrefix(key, "key:"+rootUser+":")) || (check == checkAccounts && strings.HasPrefix(key, "user:"))
}

// cutBetween rend ce qui suit start dans s, jusqu'à end.
func cutBetween(s, start, end string) (string, bool) {
	_, after, ok := strings.Cut(s, start)
	if !ok {
		return "", false
	}
	v, _, ok := strings.Cut(after, end)
	return v, ok && v != ""
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "/"
}

// LotMember : un élément d'un lot, ce qui l'y distingue (LotOf) et le paquet qui livre le
// fichier, s'il est connu.
type LotMember struct{ Part, Package string }

// LotLabel dit un lot (hors « seul: ») : son titre, ce qu'il contient en une ligne, et la
// commande qui le montre sur la machine.
func LotLabel(id string, members []LotMember) (title, contains, command string) {
	n := len(members)
	var parts, pkgs []string
	for _, m := range members {
		if m.Part != "" && !slices.Contains(parts, m.Part) {
			parts = append(parts, m.Part)
		}
		if m.Package != "" && !slices.Contains(pkgs, m.Package) {
			pkgs = append(pkgs, m.Package)
		}
	}
	slices.Sort(parts)
	slices.Sort(pkgs)
	list := strings.Join(parts, ", ")
	switch {
	case id == LotOrigin:
		return count(n, "élément d'origine", "éléments d'origine"),
			"paquets non modifiés, comptes et groupes système, ce qu'écrivent les outils reconnus", ""
	case id == lotDocker:
		c := len(parts)
		of := "de " + count(c, "conteneur", "conteneurs")
		if c == 1 {
			of = "d'un conteneur"
		}
		return count(n, "port publié", "ports publiés") + " par Docker, " + of, list, "docker ps --format '{{.Names}}\t{{.Ports}}'"
	case strings.HasPrefix(id, lotSSH):
		user := strings.TrimPrefix(id, lotSSH)
		return "Connexions SSH de " + user + " depuis " + count(len(parts), "adresse", "adresses"), list,
			"journalctl -u ssh -u sshd -g 'for " + user + " from'"
	case id == lotModified:
		cmd := "dpkg --verify"
		if len(pkgs) > 0 {
			cmd += " " + strings.Join(pkgs, " ")
		}
		return count(n, "fichier de paquet modifié", "fichiers de paquets modifiés") + " depuis l'installation", list, cmd
	case strings.HasPrefix(id, lotWritten):
		dir := strings.TrimPrefix(id, lotWritten)
		return count(n, "fichier écrit", "fichiers écrits") + " sur place dans " + dir, list, "ls -la " + dir
	case strings.HasPrefix(id, lotUnknown):
		dir := strings.TrimPrefix(id, lotUnknown)
		return count(n, "fichier", "fichiers") + " d'origine invérifiable dans " + dir, list, "ls -la " + dir
	case id == lotEmptyGroups:
		return count(n, "groupe", "groupes") + " sans membre ni droit", list, "getent group " + strings.Join(parts, " ")
	}
	return count(n, "élément", "éléments"), list, ""
}

// count : « 1 port », « 3 ports ».
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}
