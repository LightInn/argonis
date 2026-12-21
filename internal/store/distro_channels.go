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

// target : la version visée depuis cur, la dernière de sa branche ; une branche que le serveur
// ne connaît pas (version de test) vise le canal stable.
func (ch DistroChannels) target(cur string) string {
	if t := ch.Branches[k8sBranch(cur)]; t != "" {
		return t
	}
	return ch.Stable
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

// distroVersion lit « v1.35.0+k3s1 » : 1, 35, 0 et la révision de la distribution (1).
func distroVersion(v string) ([4]int, bool) {
	var n [4]int
	core, rev, _ := strings.Cut(strings.TrimPrefix(v, "v"), "+")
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
	if digits := rev[strings.LastIndexFunc(rev, func(r rune) bool { return r < '0' || r > '9' })+1:]; digits != "" {
		x, err := strconv.Atoi(digits)
		if err != nil {
			return n, false
		}
		n[3] = x
	}
	return n, true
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
