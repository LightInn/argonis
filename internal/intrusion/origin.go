package intrusion

import (
	"cmp"
	"context"
	"crypto/md5"  //nolint:gosec // dpkg note ses fichiers en MD5 : on compare, on ne protège rien
	"crypto/sha1" //nolint:gosec // apk note ses fichiers en SHA-1 : on compare, on ne protège rien
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
)

// Origine des fichiers suivis. Un fichier livré par un paquet de la distribution et non
// modifié depuis est « attendu » : on le prouve avec la base du gestionnaire de paquets, lue
// comme n'importe quel fichier (la même lecture sert l'hôte et les instances Incus).
//   - dpkg (Debian, Ubuntu) : /var/lib/dpkg/status donne les fichiers de configuration de
//     chaque paquet (« conffiles ») et leur MD5 ; /var/lib/ucf ceux que gère ucf (sshd_config),
//     et les sommes de leurs versions précédentes (ucfPrevious) ;
//     les /var/lib/dpkg/info/<paquet>.md5sums, lus seulement s'il le faut, les unités systemd
//     livrées dans /usr/lib/systemd/system, dont /etc/systemd/system ne garde que des liens.
//   - apk (Alpine) : /lib/apk/db/installed donne le SHA-1 de chaque fichier.
// La base rpm (SQLite ou Berkeley DB d'en-têtes binaires) n'est pas lue : sur Fedora, RHEL ou
// SUSE, les fichiers restent « à regarder ».

// maxPkgDB borne la lecture d'une base de paquets (le fichier status d'un gros système fait
// quelques Mio).
const maxPkgDB = 16 << 20

// pkgDpkg : la base de paquets de Debian et Ubuntu.
const pkgDpkg = "dpkg"

const (
	dpkgStatus = "/var/lib/dpkg/status"
	dpkgInfo   = "/var/lib/dpkg/info/"
	ucfHashes  = "/var/lib/ucf/hashfile"
	ucfReg     = "/var/lib/ucf/registry"
	apkDB      = "/lib/apk/db/installed"
)

// pkgFile : le paquet qui a livré un fichier et la somme de son contenu d'origine
// (« md5:<hex> » ou « sha1:<hex> ») ; ucf : fichier géré par ucf.
type pkgFile struct {
	pkg, sum string
	ucf      bool
}

// unitFile : une unité systemd livrée par un paquet (chemin absolu).
type unitFile struct{ pkg, path string }

type dpkgPkg struct{ name, file string } // file : nom du .md5sums dans /var/lib/dpkg/info

// pkgIndex est la base de paquets d'une machine, lue une fois par passage.
type pkgIndex struct {
	kind  string             // pkgDpkg, "apk", ou vide : aucune base lisible
	why   string             // si kind est vide : pourquoi
	files map[string]pkgFile // chemin absolu → paquet et somme d'origine
	pkgs  []dpkgPkg          // paquets installés (dpkg), pour lire leurs md5sums à la demande
	units map[string][]unitFile
	// shipped : fichiers de /etc, profils et gabarits de PAM notés dans les md5sums (hors conffiles).
	shipped map[string]pkgFile
	read    bool            // units et shipped chargés
	pam     *pamProfiles    // profils de PAM vérifiés, lus au premier besoin
	ucfOld  map[string]bool // « md5:<hex> chemin » des versions précédentes notées par ucf (ucfPrevious)
}

// packages charge la base de paquets au premier besoin.
func (e *Env) packages(ctx context.Context) *pkgIndex {
	if e.pkgs != nil {
		return e.pkgs
	}
	ix := &pkgIndex{files: map[string]pkgFile{}}
	e.pkgs = ix
	b, err := e.ReadMax(ctx, dpkgStatus, maxPkgDB)
	if err == nil {
		ix.kind = pkgDpkg
		ix.pkgs = parseDpkgStatus(string(b), ix.files)
		e.loadUCF(ctx, ix)
		return ix
	}
	if !skippable(err) {
		ix.why = "base des paquets illisible : " + err.Error()
		return ix
	}
	b, err = e.ReadMax(ctx, apkDB, maxPkgDB)
	switch {
	case err == nil:
		ix.kind = "apk"
		parseApkInstalled(string(b), ix.files)
	case skippable(err):
		ix.why = "aucune base de paquets lisible (dpkg ou apk)"
	default:
		ix.why = "base des paquets illisible : " + err.Error()
	}
	return ix
}

// dpkgPara est un paragraphe de /var/lib/dpkg/status.
type dpkgPara struct {
	name, arch, multi, status string
	conf                      []string // lignes « chemin md5 [obsolete] »
}

func parseDpkgPara(para string) dpkgPara {
	var p dpkgPara
	inConf := false
	for _, l := range strings.Split(para, "\n") {
		if strings.HasPrefix(l, " ") {
			if inConf {
				p.conf = append(p.conf, strings.TrimSpace(l))
			}
			continue
		}
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		inConf = k == "Conffiles"
		switch k {
		case "Package":
			p.name = v
		case "Architecture":
			p.arch = v
		case "Multi-Arch":
			p.multi = v
		case "Status":
			p.status = v
		}
	}
	return p
}

// addConffiles relève les fichiers de configuration du paquet, sauf ceux qu'il a abandonnés.
func (p dpkgPara) addConffiles(files map[string]pkgFile) {
	for _, c := range p.conf {
		f := strings.Fields(c)
		if len(f) < 2 || len(f) > 2 && f[2] == "obsolete" || len(f[1]) != 32 {
			continue
		}
		files[f[0]] = pkgFile{pkg: p.name, sum: "md5:" + f[1]}
	}
}

// parseDpkgStatus relève les fichiers de configuration des paquets présents (installés, ou
// retirés en gardant leur configuration) et rend la liste des paquets installés.
func parseDpkgStatus(s string, files map[string]pkgFile) []dpkgPkg {
	var out []dpkgPkg
	for _, para := range strings.Split(s, "\n\n") {
		p := parseDpkgPara(para)
		installed := strings.HasSuffix(p.status, " installed")
		if p.name == "" || !installed && !strings.HasSuffix(p.status, " config-files") {
			continue
		}
		p.addConffiles(files)
		if !installed {
			continue
		}
		file := p.name
		if p.multi == "same" && p.arch != "" {
			file += ":" + p.arch
		}
		out = append(out, dpkgPkg{name: p.name, file: file + ".md5sums"})
	}
	return out
}

// loadUCF ajoute les fichiers de configuration gérés par ucf (hors conffiles de dpkg).
func (e *Env) loadUCF(ctx context.Context, ix *pkgIndex) {
	hb, err := e.ReadMax(ctx, ucfHashes, maxPkgDB)
	if err != nil {
		return
	}
	owner := map[string]string{}
	if rb, err := e.ReadMax(ctx, ucfReg, maxPkgDB); err == nil {
		for _, l := range strings.Split(string(rb), "\n") {
			if f := strings.Fields(l); len(f) == 2 {
				owner[f[1]] = f[0]
			}
		}
	}
	for _, l := range strings.Split(string(hb), "\n") {
		f := strings.Fields(l)
		if len(f) != 2 || len(f[0]) != 32 {
			continue
		}
		if _, ok := ix.files[f[1]]; !ok {
			ix.files[f[1]] = pkgFile{pkg: owner[f[1]], sum: "md5:" + f[0], ucf: true}
		}
	}
}

// parseApkInstalled relève les fichiers de la base d'apk : « P: » paquet, « F: » dossier,
// « R: » fichier, « Z:Q1<base64> » son SHA-1.
func parseApkInstalled(s string, files map[string]pkgFile) {
	var pkg, dir, file string
	for _, l := range strings.Split(s, "\n") {
		if len(l) < 2 || l[1] != ':' {
			continue
		}
		v := l[2:]
		switch l[0] {
		case 'P':
			pkg, dir, file = v, "", ""
		case 'F':
			dir, file = v, ""
		case 'R':
			file = v
		case 'Z':
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, "Q1"))
			if file == "" || !strings.HasPrefix(v, "Q1") || err != nil {
				continue
			}
			p := "/" + file
			if dir != "" {
				p = "/" + dir + "/" + file
			}
			files[p] = pkgFile{pkg: pkg, sum: "sha1:" + hex.EncodeToString(raw)}
		}
	}
}

// loadShipped lit les md5sums des paquets installés et garde les unités systemd livrées
// (indexées par MD5 du contenu), les fichiers de /etc et les profils de PAM (par chemin).
func (e *Env) loadShipped(ctx context.Context, ix *pkgIndex) {
	ix.read = true
	ix.units = map[string][]unitFile{}
	ix.shipped = map[string]pkgFile{}
	for _, p := range ix.pkgs {
		if ctx.Err() != nil {
			return
		}
		b, err := e.Read(ctx, dpkgInfo+p.file)
		if err != nil {
			continue // paquet sans fichier, ou trop gros : ses unités ne seront pas reconnues
		}
		for _, l := range strings.Split(string(b), "\n") {
			ix.addMD5(p.name, l)
		}
	}
}

// addMD5 note une ligne « somme  chemin » des md5sums du paquet pkg, si elle sert.
func (ix *pkgIndex) addMD5(pkg, line string) {
	sum, path, ok := strings.Cut(line, "  ")
	if !ok || len(sum) != 32 {
		return
	}
	if strings.HasPrefix(path, "etc/") || strings.HasPrefix(path, "usr/share/pam-configs/") || strings.HasPrefix(path, "usr/share/pam/") {
		ix.shipped["/"+path] = pkgFile{pkg: pkg, sum: "md5:" + sum}
	}
	if strings.Contains(path, "systemd/system/") {
		ix.units[sum] = append(ix.units[sum], unitFile{pkg: pkg, path: "/" + path})
	}
}

func sums(data []byte) (md5hex, sha1hex string) {
	m := md5.Sum(data)  //nolint:gosec // voir l'import
	s := sha1.Sum(data) //nolint:gosec // voir l'import
	return "md5:" + hex.EncodeToString(m[:]), "sha1:" + hex.EncodeToString(s[:])
}

// origin dit si le contenu data du fichier path (empreinte fp) est celui qu'un paquet a
// livré, pourquoi, et quel paquet le livre s'il est connu. Tant que la référence attend
// d'être validée, chaque fichier lu est classé ; ensuite, seuls ceux qui ont changé depuis la
// référence (ou qu'elle n'a pas) le sont, pour dire d'un écart d'où vient le fichier.
func (e *Env) origin(ctx context.Context, path, fp string, data []byte) (expected bool, reason, pkg string) {
	if !e.classifies(path, fp, data) {
		return false, "", ""
	}
	ix := e.packages(ctx)
	if ix.kind == "" {
		return false, reasonUnknown + ix.why, ""
	}
	m, s := sums(data)
	if f, ok := ix.files[path]; ok {
		if f.ucf && f.sum != m && e.ucfPrevious(ctx, ix, path, m) {
			// Preuve de paquet, mais pas de la version courante : elle replie la référence
			// à relire et ne rabaisse aucun écart ensuite (aucun paquet rendu).
			return true, "version précédente livrée par le paquet " + cmp.Or(f.pkg, "?") +
				", non modifiée : la mise à jour l'a gardée (historique d'ucf)", ""
		}
		return pkgVerdict(f, m, s)
	}
	if ix.kind == pkgDpkg {
		if !ix.read {
			e.loadShipped(ctx, ix)
		}
		if f, ok := ix.shipped[path]; ok {
			return pkgVerdict(f, m, s)
		}
		if u, alias, ok := pickUnit(ix.units[strings.TrimPrefix(m, "md5:")], baseName(path), data); ok && strings.Contains(path, "/systemd/system/") {
			return true, "identique à " + u.path + alias + ", livré par le paquet " + u.pkg + " (unité activée)", u.pkg
		}
	}
	if ok, why, by := e.knownWriter(ctx, ix, path, data); ok {
		return true, why, by
	}
	return false, writtenHere(path), ""
}

// ucfHistory : ucf garde les états précédents de sa table des sommes, de hashfile.0 (le plus
// récent) à hashfile.7.
const ucfHistory = 8

// ucfPrevious : le contenu (MD5 m) du fichier path, géré par ucf, est-il celui d'une version
// que son paquet a livrée avant l'actuelle ? Quand une mise à jour garde le fichier en place
// sans y toucher (--force-confold, celui des mises à jour automatiques), ucf note la somme de
// la nouvelle version et pose celle-ci à côté (.ucf-dist) : la somme de l'ancienne ne reste
// que dans ses tables précédentes. Son cache (/var/lib/ucf/cache) garde la nouvelle version,
// pas l'ancienne : il ne prouve rien de plus. Une ressemblance ne compte jamais : seule une
// somme notée par ucf pour ce chemin.
func (e *Env) ucfPrevious(ctx context.Context, ix *pkgIndex, path, m string) bool {
	if ix.ucfOld == nil {
		ix.ucfOld = map[string]bool{}
		for i := range ucfHistory {
			b, err := e.ReadMax(ctx, ucfHashes+"."+strconv.Itoa(i), maxPkgDB)
			if err != nil {
				continue // table absente ou illisible : pas de preuve
			}
			for _, l := range strings.Split(string(b), "\n") {
				if f := strings.Fields(l); len(f) == 2 && len(f[0]) == 32 {
					ix.ucfOld["md5:"+f[0]+" "+f[1]] = true
				}
			}
		}
	}
	return ix.ucfOld[m+" "+path]
}

// pkgVerdict : le fichier est-il tel que son paquet l'a livré ?
func pkgVerdict(f pkgFile, m, s string) (expected bool, reason, pkg string) {
	if f.sum == m || f.sum == s {
		return true, "livré par le paquet " + cmp.Or(f.pkg, "?") + ", non modifié", f.pkg
	}
	by := "du paquet " + f.pkg
	if f.pkg == "" {
		by = "d'un paquet"
	}
	return false, "fichier " + by + reasonModified, f.pkg
}

// classifies : faut-il dire l'origine de ce fichier ? Tout fichier lu tant que la référence
// attend ; ensuite (ClassifyChanged), ceux qui diffèrent de la référence validée.
func (e *Env) classifies(path, fp string, data []byte) bool {
	if data == nil {
		return false
	}
	if e.classify {
		return true
	}
	c, known := e.cache[path]
	return e.classifyChanged && (!known || c.Fingerprint != fp)
}

// writers : fichiers que l'installation ou un outil courant écrit sur la machine. Ce n'est
// qu'un indice pour relire : le fichier reste à regarder.
var writers = map[string]string{
	"/etc/pam.d/common-":                               "pam-auth-update, à l'installation",
	"/etc/sudoers.d/90-cloud-init-users":               "cloud-init, pour le compte créé au premier démarrage",
	"/etc/ssh/sshd_config.d/50-cloud-init.conf":        "cloud-init",
	"/etc/ssh/sshd_config.d/60-cloudimg-settings.conf": "l'image cloud d'Ubuntu",
}

// writtenHere : aucun paquet n'a livré ce fichier tel quel ; il a été écrit sur la machine.
func writtenHere(path string) string {
	r := reasonWritten + " : écrit sur cette machine"
	if w := writerOf(path); w != "" {
		return r + ", d'ordinaire par " + w
	}
	return r
}

// writerOf : l'outil qui écrit d'ordinaire ce fichier, s'il est connu.
func writerOf(path string) string {
	for prefix, who := range writers {
		if strings.HasPrefix(path, prefix) {
			return who
		}
	}
	return ""
}

// pickUnit ne retient qu'une unité livrée sous le même nom, ou dont le contenu (identique)
// déclare ce nom comme alias (Alias= de [Install] : sshd.service pour ssh.service). Un contenu
// identique sous un autre nom ne prouve rien : debug-shell.service copié sur ssh.service ferait
// tourner un shell root sous un nom déjà activé.
func pickUnit(us []unitFile, name string, data []byte) (unitFile, string, bool) {
	for _, u := range us {
		if baseName(u.path) == name {
			return u, "", true
		}
	}
	if len(us) > 0 && declaresAlias(string(data), name) {
		return us[0], " dont c'est un alias déclaré", true
	}
	return unitFile{}, "", false
}

// declaresAlias : une ligne Alias= de l'unité nomme name.
func declaresAlias(unit, name string) bool {
	for _, l := range strings.Split(unit, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "Alias=")
		if ok && slices.Contains(strings.Fields(v), name) {
			return true
		}
	}
	return false
}
