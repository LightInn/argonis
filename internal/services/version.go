package services

import (
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

// Version d'un serveur sans paquet (installé à la main, archive de l'éditeur dans /opt), lue
// sans rien exécuter : ni le binaire (qui pourrait être n'importe quoi), ni une connexion au
// service (une bannière lue en local laisse des traces dans ses journaux et ses compteurs de
// connexions ratées). Faute de mieux, la version reste inconnue, et le geste le dit.

// Origines d'une version lue sans paquet (report.Service.VersionFrom).
const (
	FromPath   = "path"   // nom d'un dossier ou du binaire (« mongodb-linux-x86_64-7.0.5 »)
	FromBinary = "binary" // marque écrite dans le binaire (« nginx/1.25.3 »)
)

// Marques de version écrites dans les binaires, sûres : la chaîne n'apparaît que là, suivie de
// la version publiée. Les autres serveurs (MongoDB, Redis, MySQL…) n'écrivent leur version que
// seule, sans marque : elle se confondrait avec d'autres nombres.
var binaryMarks = map[string]*regexp.Regexp{
	idNginx:      regexp.MustCompile(`nginx/(\d+\.\d+\.\d+)[^0-9.]`),
	"apache":     regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)[^0-9.]`),
	idPostgreSQL: regexp.MustCompile(`PostgreSQL (\d+\.\d+(?:\.\d+)?) on `),
	idMariaDB:    regexp.MustCompile(`[^0-9.](\d+\.\d+\.\d+)-MariaDB`),
	// Option d'édition de liens gardée dans les informations de compilation de Go
	// (« -X github.com/k3s-io/k3s/pkg/version.Version=v1.33.1+k3s1 ») ; le module principal,
	// lui, est « (devel) ». La révision « +k3s1 » est gardée : un correctif peut ne venir qu'avec
	// la suivante (1.27.15+k3s2), et le NIST borne ses plages ainsi.
	IDK3s: regexp.MustCompile(`k3s-io/k3s/pkg/version\.Version=v(\d+\.\d+\.\d+\+k3s\d{1,3})[^0-9]`),
}

// MaxScan : au plus tant d'octets lus d'un binaire (mongod dépasse 150 Mo ; k3s fait 190 Mo et
// sa marque est vers 125 Mo).
const MaxScan = 256 << 20

var dottedVersion = regexp.MustCompile(`(?:^|[^0-9.])v?(\d+(?:\.\d+)+)(?:$|[^0-9.])`)

// ExeVersion : la version d'un serveur sans paquet, lue dans le chemin de son binaire, sinon
// dans le binaire lui-même (open : /proc/<pid>/exe, lisible même si le fichier a été remplacé).
// from vaut FromPath ou FromBinary ; "" et "" si rien de sûr n'a été trouvé.
func ExeVersion(prod Product, exe, open string) (version, from string) {
	if v := pathVersion(prod, exe); v != "" {
		return v, FromPath
	}
	if v := binaryVersion(prod, open); v != "" {
		return v, FromBinary
	}
	return "", ""
}

// minParts : nombre de parties qu'une version doit avoir pour être sûre. « 7.0 » seul vaudrait
// 7.0.0 et ferait correspondre toutes les failles de la branche ; PostgreSQL 10 et suivants
// n'ont que deux nombres (15.4).
func minParts(prod Product) int {
	if prod.MajorOnly {
		return 2
	}
	return 3
}

// pathVersion : une version dans un dossier ou le nom du binaire qui porte aussi le nom du
// produit (« /opt/mongodb-linux-x86_64-ubuntu2204-7.0.5/bin/mongod », « /usr/local/nginx-1.25.3/sbin/nginx »,
// « /opt/redis-7.2.4/bin/redis-server »). Le dernier élément du chemin qui en a une l'emporte.
func pathVersion(prod Product, exe string) string {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if !strings.HasPrefix(exe, "/") {
		return ""
	}
	hints := append([]string{strings.ToLower(prod.ID)}, prod.Exes...)
	parts := strings.Split(path.Clean(exe), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		p := strings.ToLower(parts[i])
		named := false
		for _, h := range hints {
			if strings.Contains(p, h) {
				named = true
				break
			}
		}
		if !named {
			continue
		}
		m := dottedVersion.FindAllStringSubmatch(p, -1)
		if len(m) == 0 {
			continue
		}
		v := m[len(m)-1][1]
		if len(strings.Split(v, ".")) >= minParts(prod) && upstreamName.MatchString(v) {
			return v
		}
	}
	return ""
}

// binaryVersion : la version qu'une marque sûre suit dans le binaire, lu par blocs.
func binaryVersion(prod Product, open string) string {
	mark := binaryMarks[prod.ID]
	if mark == nil || open == "" {
		return ""
	}
	f, err := os.Open(open) // /proc/<pid>/exe d'un serveur reconnu, lu sans être exécuté
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	const block, overlap = 1 << 20, 64
	buf := make([]byte, overlap+block)
	kept := 0
	for read := 0; read < MaxScan; {
		n, err := io.ReadFull(f, buf[kept:])
		read += n
		chunk := buf[:kept+n]
		if m := mark.FindSubmatch(chunk); len(m) > 1 && len(strings.Split(string(m[1]), ".")) >= minParts(prod) {
			return string(m[1])
		}
		if err != nil {
			return ""
		}
		kept = copy(buf, chunk[len(chunk)-overlap:])
	}
	return ""
}

// cleanExe : le chemin du binaire d'un serveur sans paquet, tel qu'il sera affiché ("" s'il a
// des caractères étranges : il ne sert qu'à l'information).
func cleanExe(exe string) string {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if !ValidExe(exe) {
		return ""
	}
	return exe
}
