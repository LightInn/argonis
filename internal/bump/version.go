// Package bump surveille les nouvelles versions des composants que vous déployez
// (images, charts Helm, providers et modules Terraform, collections Ansible, actions
// GitHub), à la manière de Renovate : il les repère dans vos dépôts d'infrastructure
// (Flux, Kustomize, Terraform, Ansible, Dockerfile…) et sur les conteneurs en cours,
// dit ce qui a changé, et peut ouvrir une demande de fusion qui applique les mises à jour.
package bump

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Version est une version décomposée, tolérante : « v1.2.3 », « 1.2 », « 1.2.3-alpine »,
// « 2024.10.1 ».
type Version struct {
	Raw    string
	Prefix string // « v » ou « »
	Nums   []int
	Pre    string // prérelease (rc.1, beta…) : vide pour une version stable
	Suffix string // variante de l'image (-alpine, -slim…) : doit rester identique
}

var verRe = regexp.MustCompile(`^(v?)(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?$`)

var preWords = regexp.MustCompile(`(?i)^(alpha|beta|rc|pre|preview|dev|snapshot|nightly|canary|next|test)`)

// ParseVersion lit une version ; ok vaut false pour « latest », une branche, un condensat….
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimSpace(s)
	m := verRe.FindStringSubmatch(s)
	if m == nil {
		return Version{}, false
	}
	v := Version{Raw: s, Prefix: m[1]}
	for _, p := range strings.Split(m[2], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return Version{}, false
		}
		v.Nums = append(v.Nums, n)
	}
	// Le reste est soit une prérelease (rc.1), soit une variante d'image (alpine).
	if m[3] != "" {
		if preWords.MatchString(m[3]) {
			v.Pre = m[3]
		} else {
			v.Suffix = m[3]
		}
	}
	return v, true
}

// Stable indique une version sans prérelease.
func (v Version) Stable() bool { return v.Pre == "" }

// Compare renvoie -1, 0 ou 1.
func Compare(a, b Version) int {
	for i := range max(len(a.Nums), len(b.Nums)) {
		x, y := 0, 0
		if i < len(a.Nums) {
			x = a.Nums[i]
		}
		if i < len(b.Nums) {
			y = b.Nums[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Pre == b.Pre:
		return 0
	case a.Pre == "":
		return 1
	case b.Pre == "":
		return -1
	case a.Pre < b.Pre:
		return -1
	}
	return 1
}

// Types de mise à jour.
const (
	Major = "major"
	Minor = "minor"
	Patch = "patch"
	Other = "other"
)

// UpdateType classe le saut entre deux versions.
func UpdateType(from, to Version) string {
	get := func(v Version, i int) int {
		if i < len(v.Nums) {
			return v.Nums[i]
		}
		return 0
	}
	switch {
	case get(from, 0) != get(to, 0):
		// 0.x : le saut mineur est cassant.
		return Major
	case get(from, 1) != get(to, 1):
		if get(from, 0) == 0 {
			return Major
		}
		return Minor
	case get(from, 2) != get(to, 2):
		return Patch
	}
	return Other
}

// Newest renvoie la plus récente des versions stables de même variante que cur
// (même préfixe « v », même suffixe d'image, même nombre de composantes pour les
// versions à date). ok vaut false si rien n'est plus récent.
func Newest(cur Version, candidates []string) (string, bool) {
	best := cur
	bestRaw := ""
	for _, c := range candidates {
		v, ok := ParseVersion(c)
		if !ok || !v.Stable() || v.Suffix != cur.Suffix || v.Prefix != cur.Prefix {
			continue
		}
		// Un tag « 1 » ne doit pas être comparé à « 1.2.3 » : même précision exigée.
		if len(v.Nums) != len(cur.Nums) {
			continue
		}
		if Compare(v, best) > 0 {
			best, bestRaw = v, c
		}
	}
	return bestRaw, bestRaw != ""
}

// seriesLen : les composantes qui fixent la série d'une version : la majeure, et la mineure
// quand le tag en donne une sous elle (« 7.17.27 » : 7.17 ; « 18.6-alpine » : 18 ; « 11 » : 11).
func seriesLen(v Version) int { return max(1, min(2, len(v.Nums)-1)) }

// Series écrit la série d'une version : « 7.17 » pour 7.17.27, « 18 » pour 18.6-alpine.
func Series(v Version) string {
	n := min(seriesLen(v), len(v.Nums))
	parts := make([]string, n)
	for i := range n {
		parts[i] = strconv.Itoa(v.Nums[i])
	}
	return v.Prefix + strings.Join(parts, ".")
}

// SameSeries dit si to appartient à la série de from (même majeure, même mineure si from en fixe une).
func SameSeries(from, to Version) bool {
	n := seriesLen(from)
	if len(from.Nums) < n || len(to.Nums) < n {
		return false
	}
	for i := range n {
		if from.Nums[i] != to.Nums[i] {
			return false
		}
	}
	return true
}

// NewestInSeries est Newest restreint à la série de cur : la montée qu'on fait un soir, sans
// changer de version majeure (ni de mineure quand le tag en fixe une).
func NewestInSeries(cur Version, candidates []string) (string, bool) {
	var in []string
	for _, c := range candidates {
		if v, ok := ParseVersion(c); ok && SameSeries(cur, v) {
			in = append(in, c)
		}
	}
	return Newest(cur, in)
}

// FloatsInSeries : le registre publie des tags plus précis qui prolongent cur (« 11 » et
// 11.8.2, « 7.2 » et 7.2.5) : cur désigne la dernière version de sa série et la suit, comme
// « latest » suit la dernière tout court. Il se compare alors par condensat.
func FloatsInSeries(cur Version, candidates []string) bool {
	if len(cur.Nums) == 0 || len(cur.Nums) > 2 {
		return false
	}
	for _, c := range candidates {
		v, ok := ParseVersion(c)
		if !ok || !v.Stable() || v.Suffix != cur.Suffix || v.Prefix != cur.Prefix || len(v.Nums) <= len(cur.Nums) {
			continue
		}
		if slices.Equal(v.Nums[:len(cur.Nums)], cur.Nums) {
			return true
		}
	}
	return false
}
