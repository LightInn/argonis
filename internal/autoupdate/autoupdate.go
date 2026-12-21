// Package autoupdate lit, dans les fichiers d'une machine et sans rien exécuter, si elle
// installe seule ses correctifs : unattended-upgrades (Debian, Ubuntu) ou dnf-automatic
// (RHEL, AlmaLinux, Rocky, Fedora), sa portée et la date de son dernier passage.
package autoupdate

import (
	"bufio"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/osv-scalibr/semantic"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/rootfs"
	"github.com/LightInn/argonis/internal/services"
)

// Read lit l'outil de mise à jour automatique de la machine montée sous root (« / »). nil :
// aucun outil installé. pkgs : l'inventaire de la machine, pour savoir quelles versions de la
// poche de sécurité attendent d'être installées.
//
// Tout se lit par rootfs : la racine peut être un invité vu de l'hôte (/proc/<pid>/root), où
// un lien absolu ne doit pas mener à l'hôte ni une FIFO suspendre le collecteur.
func Read(root string, pkgs []report.Package) *report.AutoUpdates {
	rt, err := rootfs.Open(root)
	if err != nil {
		return nil
	}
	defer func() { _ = rt.Close() }()
	switch {
	case exists(rt, "/usr/bin/unattended-upgrade"):
		return readAPT(rt, pkgs)
	case exists(rt, "/etc/dnf/automatic.conf"):
		return readDNF(rt)
	}
	return nil
}

// maxConf : taille lue au plus d'un fichier de configuration.
const maxConf = 1 << 20

func exists(rt *rootfs.Root, p string) bool {
	_, err := rt.Stat(p)
	return err == nil
}

// lastRun : la plus récente des dates de modification de ces fichiers ; zéro si aucun.
func lastRun(rt *rootfs.Root, paths ...string) time.Time {
	var t time.Time
	for _, p := range paths {
		if fi, err := rt.Stat(p); err == nil && fi.ModTime().After(t) {
			t = fi.ModTime()
		}
	}
	return t.UTC()
}

// masked : l'unité systemd est masquée (lien vers /dev/null).
func masked(rt *rootfs.Root, unit string) bool {
	for _, dir := range []string{"/etc/systemd/system/", "/run/systemd/system/"} {
		if l, err := rt.Readlink(dir + unit); err == nil && l == "/dev/null" {
			return true
		}
	}
	return false
}

var (
	periodicRe = regexp.MustCompile(`APT::Periodic::(Unattended-Upgrade|Enable)\s+"([^"]*)"`)
	originsRe  = regexp.MustCompile(`Unattended-Upgrade::(Origins-Pattern|Allowed-Origins)\s*\{`)
)

// readAPT : unattended-upgrades. Actif quand APT::Periodic::Unattended-Upgrade vaut autre
// chose que « 0 » (le dernier fichier de apt.conf.d l'emporte), que APT::Periodic::Enable
// ne le coupe pas, que le minuteur apt-daily-upgrade n'est pas masqué et qu'au moins une
// origine est autorisée.
func readAPT(rt *rootfs.Root, pkgs []report.Package) *report.AutoUpdates {
	au := &report.AutoUpdates{Tool: report.AutoAPT}
	periodic, enable, origins := "", "", []string(nil)
	const dir = "/etc/apt/apt.conf.d/"
	entries, _ := rt.ReadDir(dir)
	for _, e := range entries { // ordre lexical, comme apt
		b, err := rt.ReadFile(dir+e.Name(), maxConf)
		if err != nil || e.IsDir() {
			continue
		}
		text := stripComments(string(b))
		for _, m := range periodicRe.FindAllStringSubmatch(text, -1) {
			if m[1] == "Enable" {
				enable = m[2]
			} else {
				periodic = m[2]
			}
		}
		origins = append(origins, originsIn(text)...)
	}
	au.Enabled = periodic != "" && periodic != "0" && enable != "0" && len(origins) > 0 && !masked(rt, "apt-daily-upgrade.timer")
	au.SecurityOnly = len(origins) > 0 && !slices.ContainsFunc(origins, func(o string) bool {
		o = strings.ToLower(o)
		return !strings.Contains(o, "security") && !strings.Contains(o, "esm")
	})
	au.LastRun = lastRun(rt, "/var/lib/apt/periodic/unattended-upgrades-stamp", "/var/log/unattended-upgrades/unattended-upgrades.log")
	au.Pending, au.Lists = securityPending(rt, "/var/lib/apt/lists/", pkgs)
	return au
}

// stripComments retire les commentaires de apt.conf (« // », « # » en début de ligne, « /* */ »).
func stripComments(s string) string {
	for {
		i := strings.Index(s, "/*")
		if i < 0 {
			break
		}
		j := strings.Index(s[i+2:], "*/")
		if j < 0 {
			s = s[:i]
			break
		}
		s = s[:i] + s[i+2+j+2:]
	}
	var b strings.Builder
	for line := range strings.SplitSeq(s, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		if i := strings.Index(line, "//"); i >= 0 && strings.Count(line[:i], `"`)%2 == 0 {
			line = line[:i] // commentaire en fin de ligne, hors guillemets
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// originsIn : les origines autorisées des blocs Origins-Pattern et Allowed-Origins.
func originsIn(text string) []string {
	locs := originsRe.FindAllStringIndex(text, -1)
	out := make([]string, 0, 4*len(locs))
	for _, loc := range locs {
		out = append(out, quotedUntilBrace(text[loc[1]:])...)
	}
	return out
}

// quotedUntilBrace : les chaînes entre guillemets jusqu'à la première accolade fermante hors
// guillemets (« ${distro_codename} » en contient dans chaque origine).
func quotedUntilBrace(s string) []string {
	var out []string
	quoted, start := false, 0
	for i, r := range s {
		switch {
		case r == '"' && !quoted:
			quoted, start = true, i+1
		case r == '"':
			quoted = false
			if o := strings.TrimSpace(s[start:i]); o != "" {
				out = append(out, o)
			}
		case r == '}' && !quoted:
			return out
		}
	}
	return out
}

// securityPending lit les listes de paquets des poches de sécurité (fichiers « …-security_…
// _Packages » non compressés) et rend les paquets sources dont une version y attend d'être
// installée. ok est faux quand aucune liste n'est lisible.
func securityPending(rt *rootfs.Root, lists string, pkgs []report.Package) ([]string, bool) {
	installed := map[string]report.Package{} // paquet binaire → paquet de l'inventaire
	for _, p := range pkgs {
		installed[services.BinaryName(p)] = p
	}
	pending := map[string]bool{}
	ok := false
	entries, _ := rt.ReadDir(lists)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.Contains(name, "-security_") || !strings.HasSuffix(name, "_Packages") {
			continue
		}
		if scanPackages(rt, lists+name, installed, pending) {
			ok = true
		}
	}
	out := slices.Sorted(func(yield func(string) bool) {
		for k := range pending {
			if !yield(k) {
				return
			}
		}
	})
	if len(out) > report.MaxAutoPending {
		out = out[:report.MaxAutoPending]
	}
	return out, ok
}

// scanPackages parcourt une liste de paquets et ajoute à pending la source de chaque paquet
// installé dont la liste propose une autre version.
func scanPackages(rt *rootfs.Root, file string, installed map[string]report.Package, pending map[string]bool) bool {
	f, err := rt.Open(file)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var pkg, version string
	flush := func() {
		if p, ok := installed[pkg]; ok && version != "" && newer(p, version) {
			pending[p.Name] = true
		}
		pkg, version = "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			pkg = strings.TrimSpace(line[len("Package: "):])
		case strings.HasPrefix(line, "Version: "):
			version = strings.TrimSpace(line[len("Version: "):])
		}
	}
	flush()
	return sc.Err() == nil
}

// newer : la version candidate est plus récente que celle installée (faux si l'une ne se lit pas).
func newer(p report.Package, candidate string) bool {
	cur, err1 := semantic.Parse(p.Version, p.Ecosystem)
	cand, err2 := semantic.Parse(candidate, p.Ecosystem)
	if err1 != nil || err2 != nil {
		return false
	}
	c, err := cur.Compare(cand)
	return err == nil && c < 0
}

// readDNF : dnf-automatic (et dnf5). Actif quand le minuteur qui installe est activé :
// dnf-automatic-install, ou dnf-automatic avec apply_updates = yes.
func readDNF(rt *rootfs.Root) *report.AutoUpdates {
	au := &report.AutoUpdates{Tool: report.AutoDNF}
	conf := iniValues(rt, "/etc/dnf/automatic.conf", "commands")
	apply := slices.Contains([]string{"yes", "true", "1", "on"}, strings.ToLower(conf["apply_updates"]))
	wants := "/etc/systemd/system/timers.target.wants/"
	install := exists(rt, wants+"dnf-automatic-install.timer")
	timer := exists(rt, wants+"dnf-automatic.timer") || exists(rt, wants+"dnf5-automatic.timer")
	au.Enabled = install || (timer && apply)
	au.SecurityOnly = strings.EqualFold(conf["upgrade_type"], "security")
	au.LastRun = lastRun(rt, "/var/lib/systemd/timers/stamp-dnf-automatic.timer",
		"/var/lib/systemd/timers/stamp-dnf-automatic-install.timer", "/var/lib/systemd/timers/stamp-dnf5-automatic.timer")
	return au
}

// iniValues : les clés d'une section d'un fichier INI (minuscules, sans espaces).
func iniValues(rt *rootfs.Root, file, section string) map[string]string {
	out := map[string]string{}
	b, err := rt.ReadFile(file, maxConf)
	if err != nil {
		return out
	}
	cur := ""
	for line := range strings.SplitSeq(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			cur = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
		case cur == section:
			if k, v, ok := strings.Cut(line, "="); ok {
				out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
	}
	return out
}
