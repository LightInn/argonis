package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Versions publiées de k3s et de RKE2, lues une fois par jour par le collecteur aux serveurs de
// canaux des projets (update.k3s.io, update.rke2.io : ceux que lit leur script d'installation),
// avec le réglage qui coupe la lecture de la dernière version d'Argonis. Le geste d'une
// distribution dont aucun nœud n'envoie son inventaire ne se propose que si la branche de ses
// nœuds a une version plus récente (distro_targets.go).

// MetaDistroChannels : JSON, distribution (k3s, rke2) → DistroChannels.
const MetaDistroChannels = "distro_channels"

// DistroChannels : la dernière version de chaque canal d'une distribution.
type DistroChannels struct {
	Stable   string            `json:"stable"`   // canal stable : « v1.37.4+k3s1 »
	Branches map[string]string `json:"branches"` // branche de Kubernetes → sa dernière version : « 1.35 » → « v1.35.12+k3s1 »
	Checked  time.Time         `json:"checked"`
}

// supportedBranches : branches que la distribution suit encore, les trois dernières (k3s comme
// RKE2) ; le canal stable donne la plus récente. Une branche plus ancienne garde son canal
// (update.k3s.io les liste depuis la 1.16), mais plus de correctifs.
const supportedBranches = 3

// plan : la cible des nœuds dont la plus récente des versions est newest. La dernière de sa
// branche, ou, si cette branche n'est plus suivie, la dernière de la plus ancienne branche suivie
// (eol). ok faux : la branche n'a pas de canal lu, la cible est inconnue (jamais le canal stable,
// qui sauterait plusieurs versions mineures).
func (ch DistroChannels) plan(newest string) (target string, eol, ok bool) {
	branch := k8sBranch(newest)
	if floor, ok := floorBranch(ch.Stable); ok && branchBefore(branch, floor) {
		t := ch.Branches[floor]
		return t, true, t != ""
	}
	t := ch.Branches[branch]
	return t, false, t != ""
}

// floorBranch : la plus ancienne branche suivie, d'après la version du canal stable.
func floorBranch(stable string) (string, bool) {
	major, minor, ok := branchParts(k8sBranch(stable))
	if !ok || minor < supportedBranches-1 {
		return "", false
	}
	return strconv.Itoa(major) + "." + strconv.Itoa(minor-supportedBranches+1), true
}

// branchParts : « 1.35 » → 1, 35.
func branchParts(b string) (major, minor int, ok bool) {
	ma, mi, found := strings.Cut(b, ".")
	x, err1 := strconv.Atoi(ma)
	y, err2 := strconv.Atoi(mi)
	return x, y, found && err1 == nil && err2 == nil
}

// branchBefore dit si la branche a précède b (deux branches lisibles de même version majeure).
func branchBefore(a, b string) bool {
	ma, ia, ok1 := branchParts(a)
	mb, ib, ok2 := branchParts(b)
	return ok1 && ok2 && ma == mb && ia < ib
}

// branchesBetween : les branches de from (exclue) à to (incluse) : « 1.28 », « 1.35 » → 1.29 … 1.35.
func branchesBetween(from, to string) []string {
	ma, ia, ok1 := branchParts(from)
	mb, ib, ok2 := branchParts(to)
	if !ok1 || !ok2 || ma != mb {
		return nil
	}
	var out []string
	for m := ia + 1; m <= ib; m++ {
		out = append(out, strconv.Itoa(ma)+"."+strconv.Itoa(m))
	}
	return out
}

// SetDistroChannels garde les canaux lus pour une distribution, sans toucher aux autres.
func (s *Store) SetDistroChannels(ctx context.Context, distro string, ch DistroChannels) error {
	all := s.distroChannels(ctx)
	all[distro] = ch
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	if err := s.SetMeta(ctx, MetaDistroChannels, string(b)); err != nil {
		return err
	}
	s.TouchData(ctx) // le plan en dépend : le geste de la distribution paraît ou disparaît
	return nil
}

// ClearDistroChannels oublie les canaux lus (lecture coupée par le réglage).
func (s *Store) ClearDistroChannels(ctx context.Context) error {
	res, err := s.exec(ctx, `DELETE FROM meta WHERE key=?`, MetaDistroChannels)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.TouchData(ctx)
	}
	return nil
}

// distroChannels : les canaux lus, par distribution (vide : jamais lus, ou illisibles).
func (s *Store) distroChannels(ctx context.Context) map[string]DistroChannels {
	out := map[string]DistroChannels{}
	if v, _ := s.Meta(ctx, MetaDistroChannels); v != "" {
		_ = json.Unmarshal([]byte(v), &out) // illisible : comme jamais lus
	}
	return out
}

// KubeDistros : les distributions (k3s, rke2) dont la liste des nœuds d'un cluster donne la
// version ; le collecteur ne lit que leurs canaux.
func (s *Store) KubeDistros(ctx context.Context) ([]string, error) {
	seen := map[string]bool{}
	err := s.each(ctx, `SELECT versions FROM kube_coverage WHERE versions != ''`, func(r *sql.Rows) error {
		var v string
		if err := r.Scan(&v); err != nil {
			return err
		}
		for _, d := range []string{report.ManagerK3s, report.ManagerRKE2} {
			if strings.Contains(v, "+"+d) {
				seen[d] = true
			}
		}
		return nil
	})
	var out []string
	for _, d := range []string{report.ManagerK3s, report.ManagerRKE2} {
		if seen[d] {
			out = append(out, d)
		}
	}
	return out, err
}

// distroVersion lit « v1.35.0+k3s1 » : 1, 35, 0, préversion (-1 et son numéro, 0 sinon) et la
// révision de la distribution (1).
func distroVersion(v string) ([6]int, bool) {
	var n [6]int
	core, rev, _ := strings.Cut(strings.TrimPrefix(v, "v"), "+")
	// Préversion (« v1.35.0-rc1+k3s1 ») : avant la version qu'elle précède, rangée par son numéro.
	if c, pre, found := strings.Cut(core, "-"); found {
		x, err := strconv.Atoi(pre[strings.LastIndexFunc(pre, nonDigit)+1:])
		if err != nil {
			return n, false
		}
		core, n[3], n[4] = c, -1, x
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return n, false
	}
	for i, p := range parts {
		x, err := strconv.Atoi(p)
		if err != nil {
			return n, false
		}
		n[i] = x
	}
	// La révision est le nombre qui finit « k3s1 », « rke2r2 ».
	if digits := rev[strings.LastIndexFunc(rev, nonDigit)+1:]; digits != "" {
		x, err := strconv.Atoi(digits)
		if err != nil {
			return n, false
		}
		n[5] = x
	}
	return n, true
}

func nonDigit(r rune) bool { return r < '0' || r > '9' }

// distroPre dit si v est une préversion (« v1.35.13-rc1+k3s1 »).
func distroPre(v string) bool {
	n, ok := distroVersion(v)
	return ok && n[3] < 0
}

// distroReadable dit si v se compare (distroVersion la lit).
func distroReadable(v string) bool {
	_, ok := distroVersion(v)
	return ok
}

// distroNewer dit si a est plus récente que b (deux versions lisibles).
func distroNewer(a, b string) bool {
	x, ok1 := distroVersion(a)
	y, ok2 := distroVersion(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}
