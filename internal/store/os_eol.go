package store

import (
	"cmp"
	"context"
	"database/sql"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Fin de support du système d'une machine ou d'une image (Debian, Ubuntu, Alpine).
//
// Une version de distribution que la sécurité ne suit plus ne reçoit plus de correctif : ses
// failles sans correctif publié ne seront jamais corrigées, il ne sert à rien de les attendre.
// Les dates viennent d'endoflife.date (le même client que pour les services), et à défaut d'un
// repli embarqué, daté de la version d'Argonis.
//
// Ce qui compte pour chaque distribution (les champs d'endoflife.date) :
//
//   - Debian : « eol » est la fin de la LTS, suivie par la même archive de sécurité que la
//     version stable (apt la reçoit sans rien faire) : jusque-là, les correctifs viennent. Après,
//     seul un support payant (ELTS, « extendedSupport ») en publie ailleurs.
//   - Ubuntu : « eol » est la fin de la maintenance standard ; « extendedSupport » celle d'ESM, qui
//     ne s'installe qu'avec Ubuntu Pro. Une machine qui a déjà des paquets « +esm » l'a.
//   - Alpine : « eol » est la fin du suivi de la branche, sans rien après.

// Distributions suivies (OSEnd.Distro).
const (
	distroDebian = "Debian"
	distroUbuntu = "Ubuntu"
	distroAlpine = "Alpine"
)

// Produits endoflife.date des distributions suivies.
const (
	eolDebian = "debian"
	eolUbuntu = "ubuntu"
	eolAlpine = "alpine"
)

// Phases d'un système (OSEnd.Phase).
const (
	OSEnded = "ended" // plus aucun correctif gratuit : ses failles sans correctif attendent pour rien
	OSPro   = "pro"   // Ubuntu après la maintenance standard : correctifs seulement avec Ubuntu Pro (ESM)
)

// osNow : la date à laquelle les fins de support sont jugées (les tests la fixent).
var osNow = time.Now

// OSEnd : la fin de support du système d'un écosystème (« Debian:11 »), partagée entre les
// constats (ne pas modifier).
type OSEnd struct {
	Distro  string // « Debian », « Ubuntu », « Alpine »
	Version string // « 11 », « 20.04 », « 3.18 »
	Phase   string // OSEnded, OSPro
	// EOL : fin du suivi de sécurité gratuit (Debian : LTS comprise ; Ubuntu : maintenance standard).
	EOL time.Time
	// Extended : fin du support étendu, payant ou sur abonnement (ELTS, Ubuntu Pro) ; zéro : aucun.
	Extended time.Time
	// Paid : le support étendu payant court encore (ELTS de Debian), ailleurs que dans l'archive suivie.
	Paid    bool
	Next    string    // version suivie vers laquelle migrer (la plus récente ; une LTS pour Ubuntu)
	NextEOL time.Time // fin du suivi de sécurité de Next
	Offline bool      // dates du repli embarqué : endoflife.date n'a pas encore été lu
}

// Name : « Debian 11 ».
func (o *OSEnd) Name() string { return o.Distro + " " + o.Version }

// NextName : « Debian 13 » ("" : aucune version suivie connue).
func (o *OSEnd) NextName() string {
	if o.Next == "" {
		return ""
	}
	return o.Distro + " " + o.Next
}

// Never : ses failles sans correctif publié ne seront jamais corrigées.
func (o *OSEnd) Never() bool { return o != nil && o.Phase == OSEnded }

// osRelease : le produit endoflife.date et la version d'un écosystème de paquets système :
// « Debian:11 » → debian, 11 ; « Ubuntu:22.04:LTS » ou « Ubuntu:Pro:18.04:LTS » → ubuntu,
// 22.04 ; « Alpine:v3.18 » → alpine, 3.18. ok faux pour tout autre écosystème.
func osRelease(eco string) (product, version string, ok bool) {
	parts := strings.Split(eco, ":")
	if len(parts) < 2 {
		return "", "", false
	}
	switch parts[0] {
	case distroDebian:
		v := parts[1]
		return eolDebian, v, v != "" && strings.Trim(v, "0123456789") == ""
	case distroUbuntu:
		for _, p := range parts[1:] {
			if len(p) == 5 && p[2] == '.' && strings.Trim(p, "0123456789.") == "" {
				return eolUbuntu, p, true
			}
		}
	case distroAlpine:
		v := strings.TrimPrefix(parts[1], "v")
		return eolAlpine, v, strings.Count(v, ".") == 1 && strings.Trim(v, "0123456789.") == ""
	}
	return "", "", false
}

func distroLabel(product string) string {
	switch product {
	case eolDebian:
		return distroDebian
	case eolUbuntu:
		return distroUbuntu
	}
	return distroAlpine
}

// osEndOf : la fin de support de l'écosystème eco à la date now, d'après les branches connues
// de sa distribution ; nil quand le système est suivi (ou inconnu). Pendant la LTS de Debian,
// il l'est : les correctifs arrivent par la même archive.
func osEndOf(eco string, cycles map[string][]EOLCycle, offline map[string]bool, now time.Time) *OSEnd {
	product, version, ok := osRelease(eco)
	if !ok {
		return nil
	}
	cs := cycles[product]
	i := slices.IndexFunc(cs, func(c EOLCycle) bool { return c.Cycle == version })
	if i < 0 || cs[i].EOL.IsZero() {
		return nil // branche inconnue (trop récente pour le repli) ou sans date : rien à dire
	}
	c := cs[i]
	o := &OSEnd{Distro: distroLabel(product), Version: version, EOL: c.EOL, Extended: c.Extended, Offline: offline[product]}
	switch {
	case now.Before(c.EOL):
		return nil
	case product == eolUbuntu && now.Before(c.Extended):
		o.Phase = OSPro
	default:
		o.Phase = OSEnded
		o.Paid = product == eolDebian && now.Before(c.Extended)
	}
	if n, ok := nextRelease(product, cs, now); ok && versionLess(version, n.Cycle) {
		o.Next, o.NextEOL = n.Cycle, n.EOL
	}
	return o
}

// nextRelease : la version suivie la plus récente (une LTS pour Ubuntu : les autres ne vivent
// que neuf mois), celle vers laquelle migrer.
func nextRelease(product string, cs []EOLCycle, now time.Time) (EOLCycle, bool) {
	var best EOLCycle
	found := false
	for _, c := range cs {
		if c.EOL.IsZero() || !now.Before(c.EOL) || (product == eolUbuntu && !ubuntuLTS(c.Cycle)) {
			continue
		}
		if !found || versionLess(best.Cycle, c.Cycle) {
			best, found = c, true
		}
	}
	return best, found
}

// ubuntuLTS : une version LTS d'Ubuntu sort en avril d'une année paire (« 24.04 »).
func ubuntuLTS(v string) bool {
	y, err := strconv.Atoi(v[:min(2, len(v))])
	return err == nil && y%2 == 0 && strings.HasSuffix(v, ".04")
}

// versionLess compare deux versions de distribution, nombre par nombre (« 3.9 » < « 3.18 »).
func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// DistroProducts : les produits endoflife.date des systèmes de l'inventaire (debian, ubuntu,
// alpine), et missing : l'un d'eux n'a encore aucune branche lue (le repli embarqué sert alors).
func (s *Store) DistroProducts(ctx context.Context) (products []string, missing bool, err error) {
	have := map[string]bool{}
	if err := s.each(ctx, `SELECT DISTINCT product FROM eol_cycles WHERE product IN (?, ?, ?)`, func(r *sql.Rows) error {
		var p string
		if err := r.Scan(&p); err != nil {
			return err
		}
		have[p] = true
		return nil
	}, eolDebian, eolUbuntu, eolAlpine); err != nil {
		return nil, false, err
	}
	for _, like := range []string{"Debian:%", "Ubuntu:%", "Alpine:%"} {
		ecos, err := s.ecosystemsLike(ctx, like)
		if err != nil {
			return nil, false, err
		}
		for _, e := range ecos {
			if p, _, ok := osRelease(e); ok && !slices.Contains(products, p) {
				products = append(products, p)
				missing = missing || !have[p]
			}
		}
	}
	slices.Sort(products)
	return products, missing, nil
}

// loadOSEnds : la fin de support de chaque système de l'inventaire en fin de suivi, par écosystème (« Debian:11 »). Les branches lues sur endoflife.date priment sur
// le repli embarqué, branche par branche.
func (s *Store) loadOSEnds(ctx context.Context, ecos []string, now time.Time) (map[string]*OSEnd, error) {
	cycles := map[string][]EOLCycle{}
	read := map[string]bool{}
	if err := s.each(ctx, `SELECT product, cycle, eol, extended FROM eol_cycles WHERE product IN (?, ?, ?)`, func(r *sql.Rows) error {
		var p, eol, ext string
		var c EOLCycle
		if err := r.Scan(&p, &c.Cycle, &eol, &ext); err != nil {
			return err
		}
		c.EOL, _ = time.Parse(time.DateOnly, eol)
		c.Extended, _ = time.Parse(time.DateOnly, ext)
		cycles[p] = append(cycles[p], c)
		read[p] = true
		return nil
	}, eolDebian, eolUbuntu, eolAlpine); err != nil {
		return nil, err
	}
	offline := map[string]bool{}
	for p, fb := range osEOLFallback {
		offline[p] = !read[p]
		for _, c := range fb {
			if !slices.ContainsFunc(cycles[p], func(x EOLCycle) bool { return x.Cycle == c.Cycle }) {
				cycles[p] = append(cycles[p], c)
			}
		}
	}
	out := map[string]*OSEnd{}
	for _, e := range ecos {
		if o := osEndOf(e, cycles, offline, now); o != nil {
			out[e] = o
		}
	}
	return out, nil
}

// loadPkgInputs : les paquets vulnérables de chaque source, et la fin de support de leur
// système, notée sur chacun. Une source Ubuntu qui a des paquets d'ESM (« +esm ») a Ubuntu Pro :
// ses correctifs arrivent encore, son système n'est pas compté en fin de support.
//
// Les systèmes viennent de l'inventaire, pas des failles : une Debian finie pour laquelle plus
// rien n'est publié n'a aucun paquet vulnérable, et c'est elle qui a le plus besoin du geste
// (in.osEnds, source → systèmes finis).
func (s *Store) loadPkgInputs(ctx context.Context, in *snapInputs, used map[string]bool) error {
	var err error
	if in.bySource, err = s.loadVulnerablePkgs(ctx, used); err != nil {
		return err
	}
	systems, err := s.systemsBySource(ctx, used)
	if err != nil {
		return err
	}
	ends, err := s.loadOSEnds(ctx, slices.Collect(maps.Keys(systems)), osNow())
	if err != nil || len(ends) == 0 {
		return err
	}
	var pro map[string]bool
	for _, o := range ends {
		if o.Phase == OSPro && pro == nil {
			if pro, err = s.proSources(ctx); err != nil {
				return err
			}
		}
	}
	markOSEnds(in.bySource, ends, pro)
	in.osEnds = sourceEnds(systems, ends, pro)
	return nil
}

// systemsBySource : les systèmes (Debian, Ubuntu, Alpine) de l'inventaire, par écosystème, et
// les sources présentes (used) qui en ont des paquets. Un seul parcours de l'index packages_key,
// sur les trois intervalles d'écosystèmes (pas LIKE, que l'index ne sert pas).
func (s *Store) systemsBySource(ctx context.Context, used map[string]bool) (map[string][]string, error) {
	out := map[string][]string{}
	err := s.each(ctx, `SELECT DISTINCT ecosystem, source FROM packages
WHERE (ecosystem >= 'Alpine:' AND ecosystem < 'Alpine;') OR (ecosystem >= 'Debian:' AND ecosystem < 'Debian;') OR (ecosystem >= 'Ubuntu:' AND ecosystem < 'Ubuntu;')`, func(r *sql.Rows) error {
		var eco, src string
		if err := r.Scan(&eco, &src); err != nil {
			return err
		}
		if used[src] {
			out[eco] = append(out[eco], src)
		} else if _, ok := out[eco]; !ok {
			out[eco] = nil
		}
		return nil
	})
	return out, err
}

// sourceEnds : pour chaque source, les systèmes finis qu'elle contient (sauf Ubuntu Pro, pro).
func sourceEnds(systems map[string][]string, ends map[string]*OSEnd, pro map[string]bool) map[string][]sourceEnd {
	out := map[string][]sourceEnd{}
	for _, eco := range slices.Sorted(maps.Keys(ends)) {
		o := ends[eco]
		for _, src := range systems[eco] {
			if o.Phase != OSPro || !pro[src] {
				out[src] = append(out[src], sourceEnd{eco: eco, end: o})
			}
		}
	}
	return out
}

// sourceEnd : un système fini présent dans une source, et son écosystème (« Debian:11 »).
type sourceEnd struct {
	eco string
	end *OSEnd
}

// markOSEnds note sur chaque paquet vulnérable la fin de support de son système, sauf sous
// Ubuntu Pro (sources de pro).
func markOSEnds(bySource map[string]map[PkgKey]*pkgAgg, ends map[string]*OSEnd, pro map[string]bool) {
	for src, pkgs := range bySource {
		for k, a := range pkgs {
			if o := ends[k.Ecosystem]; o != nil && (o.Phase != OSPro || !pro[src]) {
				a.osEnd = o
			}
		}
	}
}

// proSources : les sources Ubuntu dont un paquet installé vient d'ESM (« +esm »). Les
// écosystèmes Ubuntu sont pris par un intervalle, que l'index packages_key sert (pas LIKE).
func (s *Store) proSources(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	err := s.each(ctx, `SELECT DISTINCT source FROM packages WHERE ecosystem >= 'Ubuntu:' AND ecosystem < 'Ubuntu;' AND version LIKE '%+esm%'`, func(r *sql.Rows) error {
		var src string
		if err := r.Scan(&src); err != nil {
			return err
		}
		out[src] = true
		return nil
	})
	return out, err
}

func dateText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.DateOnly)
}

// dayMonthYear : « 31 août 2026 ».
func dayMonthYear(t time.Time) string {
	return strconv.Itoa(t.Day()) + " " + frMonths[t.Month()-1] + " " + strconv.Itoa(t.Year())
}

var frMonths = [...]string{"janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"}

// osEOLFallback : le repli hors ligne, d'après endoflife.date au 21 décembre 2026 (eol, et
// extendedSupport quand il y en a un). Seules les branches encore rencontrées.
var osEOLFallback = map[string][]EOLCycle{
	eolDebian: fallbackCycles(
		"8", "2020-06-30", "2025-06-30",
		"9", "2022-07-01", "2027-06-30",
		"10", "2024-06-30", "2029-06-30",
		"11", "2026-08-31", "2031-06-30",
		"12", "2028-06-30", "2033-06-30",
		"13", "2030-06-30", "2035-06-30",
	),
	eolUbuntu: fallbackCycles(
		"14.04", "2019-04-02", "2024-04-02",
		"16.04", "2021-04-02", "2026-04-02",
		"18.04", "2023-05-31", "2028-04-26",
		"20.04", "2025-05-31", "2030-04-23",
		"20.10", "2021-07-22", "",
		"21.04", "2022-01-20", "",
		"21.10", "2022-07-14", "",
		"22.04", "2027-06-01", "2032-04-21",
		"22.10", "2023-07-20", "",
		"23.04", "2024-01-20", "",
		"23.10", "2024-07-12", "",
		"24.04", "2029-05-31", "2034-04-25",
		"24.10", "2025-07-10", "",
		"25.04", "2026-01-15", "",
		"25.10", "2026-07-09", "",
		"26.04", "2031-05-29", "2036-04-23",
		"26.10", "2027-07-15", "",
	),
	eolAlpine: fallbackCycles(
		"3.12", "2022-05-01", "",
		"3.13", "2022-11-01", "",
		"3.14", "2023-05-01", "",
		"3.15", "2023-11-01", "",
		"3.16", "2024-05-23", "",
		"3.17", "2024-11-22", "",
		"3.18", "2025-05-09", "",
		"3.19", "2025-11-01", "",
		"3.20", "2026-04-01", "",
		"3.21", "2026-11-01", "",
		"3.22", "2027-05-01", "",
		"3.23", "2027-11-01", "",
		"3.24", "2028-06-01", "",
		"3.25", "2028-11-01", "",
	),
}

// fallbackCycles : des triplets (branche, eol, support étendu).
func fallbackCycles(v ...string) []EOLCycle {
	out := make([]EOLCycle, 0, len(v)/3)
	for i := 0; i+2 < len(v); i += 3 {
		c := EOLCycle{Cycle: v[i]}
		c.EOL, _ = time.Parse(time.DateOnly, v[i+1])
		c.Extended, _ = time.Parse(time.DateOnly, v[i+2])
		out = append(out, c)
	}
	slices.SortFunc(out, func(p, q EOLCycle) int { return cmp.Compare(p.EOL.Unix(), q.EOL.Unix()) })
	return out
}
