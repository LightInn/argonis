package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DefaultDebianTrackerURL est l'export JSON du suivi de sécurité de Debian : pour chaque
// paquet source et chaque CVE, l'état dans chaque version de Debian (environ 100 Mo, 17 Mo
// compressé en transit).
const DefaultDebianTrackerURL = "https://security-tracker.debian.org/tracker/data/json"

// États d'une faille non corrigée que Debian a décidé de laisser, du plus au moins net.
const (
	DistroIgnored   = "ignored"     // no-dsa, ignored : ne sera pas corrigée dans cette version
	DistroEOL       = "end-of-life" // paquet plus suivi par la sécurité dans cette version
	DistroPostponed = "postponed"   // no-dsa, postponed : corrigée plus tard (version intermédiaire)
	DistroNoDSA     = "no-dsa"      // pas d'avis de sécurité : impact mineur, correction éventuelle plus tard
)

// DistroStatus est la décision de Debian pour une CVE d'un paquet source, dans une version.
type DistroStatus struct {
	Ecosystem string // « Debian:13 »
	Source    string // paquet source
	CVE       string
	Status    string // DistroIgnored, DistroEOL, DistroPostponed ou DistroNoDSA
	Note      string // raison donnée par Debian (« Minor issue »), en anglais
}

// debianReleases : nom de code de chaque version de Debian.
var debianReleases = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14", "duke": "15",
}

// DebianTracker lit le suivi de sécurité de Debian.
type DebianTracker struct {
	HTTP *http.Client
	URL  string
	UA   string
}

// NewDebianTracker renvoie un client ; une adresse vide prend celle par défaut. Le délai
// borne tout le téléchargement : le collecteur n'attend jamais plus.
func NewDebianTracker(u, version string) *DebianTracker {
	if u == "" {
		u = DefaultDebianTrackerURL
	}
	return &DebianTracker{HTTP: &http.Client{Timeout: 5 * time.Minute}, URL: u, UA: "argonis/" + version}
}

// Statuses renvoie les failles encore ouvertes que Debian a décidé de laisser, pour les
// versions demandées (« Debian:13 »). Le fichier est lu en flux, jeton par jeton : la mémoire
// ne dépend pas de sa taille, seulement du nombre de décisions gardées.
func (d *DebianTracker) Statuses(ctx context.Context, ecosystems []string) ([]DistroStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.URL, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", d.UA)
	res, err := d.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("suivi Debian : %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("suivi Debian : HTTP %d", res.StatusCode)
	}
	out, err := ParseDebianTracker(io.LimitReader(res.Body, 1<<30), ecosystems)
	if err != nil {
		return nil, fmt.Errorf("suivi Debian : %w", err)
	}
	return out, nil
}

// ParseDebianTracker lit l'export JSON du suivi de Debian en flux.
func ParseDebianTracker(r io.Reader, ecosystems []string) ([]DistroStatus, error) {
	want := map[string]string{} // nom de code → écosystème OSV
	for _, eco := range ecosystems {
		for code, n := range debianReleases {
			if eco == "Debian:"+n {
				want[code] = eco
			}
		}
	}
	p := trackerParser{dec: json.NewDecoder(r), want: want}
	if err := p.object(func(source string) error {
		return p.object(func(cve string) error {
			return p.object(func(field string) error {
				if field != "releases" || !strings.HasPrefix(cve, "CVE-") {
					return p.skip()
				}
				return p.object(func(release string) error { return p.release(source, cve, release) })
			})
		})
	}); err != nil {
		return nil, err
	}
	return p.out, nil
}

type trackerParser struct {
	dec  *json.Decoder
	want map[string]string
	out  []DistroStatus
}

var errTrackerFormat = errors.New("format inattendu")

// object lit un objet et appelle each pour chaque clé, qui doit consommer la valeur.
func (p *trackerParser) object(each func(key string) error) error {
	if err := p.delim('{'); err != nil {
		return err
	}
	for p.dec.More() {
		t, err := p.dec.Token()
		if err != nil {
			return err
		}
		k, ok := t.(string)
		if !ok {
			return errTrackerFormat
		}
		if err := each(k); err != nil {
			return err
		}
	}
	return p.delim('}')
}

func (p *trackerParser) delim(want json.Delim) error {
	t, err := p.dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != want {
		return errTrackerFormat
	}
	return nil
}

// skip saute une valeur, quelle qu'elle soit.
func (p *trackerParser) skip() error {
	depth := 0
	for {
		t, err := p.dec.Token()
		if err != nil {
			return err
		}
		if d, ok := t.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
		if depth == 0 {
			return nil
		}
	}
}

// release lit l'état d'une CVE dans une version et garde les décisions de ne pas corriger.
func (p *trackerParser) release(source, cve, code string) error {
	eco, ok := p.want[code]
	if !ok {
		return p.skip()
	}
	var st, urgency, nodsa, reason string
	nodsaSeen := false
	if err := p.object(func(field string) error {
		var dst *string
		switch field {
		case "status":
			dst = &st
		case "urgency":
			dst = &urgency
		case "nodsa":
			dst, nodsaSeen = &nodsa, true
		case "nodsa_reason":
			dst = &reason
		default:
			return p.skip()
		}
		t, err := p.dec.Token()
		if err != nil {
			return err
		}
		*dst, _ = t.(string)
		return nil
	}); err != nil || st != "open" {
		return err
	}
	if status := decision(urgency, nodsaSeen, reason); status != "" {
		p.out = append(p.out, DistroStatus{Ecosystem: eco, Source: source, CVE: cve, Status: status, Note: strings.TrimSpace(nodsa)})
	}
	return nil
}

// decision : la décision de Debian pour une faille ouverte, "" s'il n'en a pas pris.
func decision(urgency string, nodsa bool, reason string) string {
	switch {
	case urgency == DistroEOL:
		return DistroEOL
	case !nodsa:
		return ""
	case reason == DistroIgnored, reason == DistroPostponed:
		return reason
	}
	return DistroNoDSA
}
