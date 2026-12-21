package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// DefaultUbuntuCVEURL : la fiche JSON d'une CVE dans le suivi de sécurité d'Ubuntu s'obtient
// en ajoutant « CVE-AAAA-NNNN.json » (environ 10 ko). Ubuntu ne publie pas d'export complet
// léger : Argonis ne lit que les CVE sans correctif présentes sur ses machines Ubuntu.
const DefaultUbuntuCVEURL = "https://ubuntu.com/security/cves/"

// ubuntuReleases : nom de code de chaque version d'Ubuntu.
var ubuntuReleases = map[string]string{
	"trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04", "groovy": "20.10",
	"hirsute": "21.04", "impish": "21.10", "jammy": "22.04", "kinetic": "22.10", "lunar": "23.04",
	"mantic": "23.10", "noble": "24.04", "oracular": "24.10", "plucky": "25.04", "questing": "25.10",
	"resolute": "26.04",
}

// UbuntuTracker lit le suivi de sécurité d'Ubuntu, une CVE à la fois.
type UbuntuTracker struct {
	HTTP *http.Client
	URL  string // préfixe des fiches, terminé par « / »
	UA   string
}

// NewUbuntuTracker renvoie un client ; une adresse vide prend celle par défaut.
func NewUbuntuTracker(u, version string) *UbuntuTracker {
	if u == "" {
		u = DefaultUbuntuCVEURL
	}
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return &UbuntuTracker{HTTP: &http.Client{Timeout: 30 * time.Second}, URL: u, UA: "argonis/" + version}
}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// Status lit la fiche d'une CVE et rend les décisions d'Ubuntu pour les versions demandées
// (« Ubuntu:24.04 », « Ubuntu:22.04:LTS »). Une CVE inconnue d'Ubuntu (404) n'a pas de décision.
func (u *UbuntuTracker) Status(ctx context.Context, cve string, ecosystems []string) ([]DistroStatus, error) {
	if !cveID.MatchString(cve) {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.URL+cve+".json", http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", u.UA)
	res, err := u.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("suivi Ubuntu : %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, nil
	default:
		return nil, fmt.Errorf("suivi Ubuntu : HTTP %d", res.StatusCode)
	}
	out, err := ParseUbuntuCVE(io.LimitReader(res.Body, 4<<20), cve, ecosystems)
	if err != nil {
		return nil, fmt.Errorf("suivi Ubuntu : %w", err)
	}
	return out, nil
}

// ubuntuCVE : ce qu'Argonis lit d'une fiche.
type ubuntuCVE struct {
	Packages []struct {
		Name     string `json:"name"`
		Statuses []struct {
			Release     string `json:"release_codename"`
			Status      string `json:"status"`
			Description string `json:"description"`
		} `json:"statuses"`
	} `json:"packages"`
}

var isoDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// ParseUbuntuCVE lit une fiche : « ignored » (ne sera pas corrigée) et « deferred » (correctif
// reporté). « ignored » pour fin de vie ou de support standard de la version n'est pas retenu. Les autres états (needed,
// needs-triage, pending, released, not-affected) ne sont pas des décisions de laisser la faille.
func ParseUbuntuCVE(r io.Reader, cve string, ecosystems []string) ([]DistroStatus, error) {
	var c ubuntuCVE
	if err := json.NewDecoder(r).Decode(&c); err != nil {
		return nil, err
	}
	var out []DistroStatus
	for _, p := range c.Packages {
		for _, s := range p.Statuses {
			ver, ok := ubuntuReleases[s.Release]
			if st, note := ubuntuDecision(s.Status, s.Description); ok && st != "" {
				out = appendUbuntu(out, ecosystems, ver, DistroStatus{Source: p.Name, CVE: cve, Status: st, Note: note})
			}
		}
	}
	return out, nil
}

// appendUbuntu ajoute la décision pour chaque écosystème demandé de la version ver.
func appendUbuntu(out []DistroStatus, ecosystems []string, ver string, d DistroStatus) []DistroStatus {
	for _, eco := range ecosystems {
		if ubuntuVersion(eco) == ver {
			d.Ecosystem = eco
			out = append(out, d)
		}
	}
	return out
}

func ubuntuDecision(status, desc string) (st, note string) {
	d := strings.ToLower(desc)
	if strings.HasPrefix(d, "http://") || strings.HasPrefix(d, "https://") {
		desc = "" // lien vers le correctif amont : rien à lire dans une raison
	}
	switch status {
	case "ignored":
		if strings.Contains(d, "end of life") || strings.Contains(d, "end of standard support") {
			// Toute la version n'est plus suivie : aucune de ses failles ne sera corrigée, elle est
			// plus exposée, pas moins. Ce n'est jamais une raison de ranger la faille.
			return "", ""
		}
		return DistroIgnored, desc
	case "deferred":
		if isoDate.MatchString(desc) {
			desc = "" // date de la décision : rien à dire de plus
		}
		return DistroPostponed, desc
	}
	return "", ""
}

// ubuntuVersion : « 24.04 » pour « Ubuntu:24.04 », « Ubuntu:22.04:LTS » ou « Ubuntu:Pro:18.04:LTS ».
func ubuntuVersion(eco string) string {
	parts := strings.Split(eco, ":")
	if len(parts) < 2 || parts[0] != "Ubuntu" {
		return ""
	}
	for _, p := range parts[1:] {
		if len(p) == 5 && p[2] == '.' {
			return p
		}
	}
	return ""
}
