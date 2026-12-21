package intel

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultNVDURL est l'API CVE 2.0 du NIST.
const DefaultNVDURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// NVD lit la sévérité CVSS d'une CVE dans la base du NIST. Sert aux failles dont
// l'avis OSV ne porte pas de score (fréquent juste après publication).
type NVD struct {
	HTTP *http.Client
	URL  string
	Key  string // clé d'API facultative : 50 requêtes par 30 s au lieu de 5
	UA   string

	// Rythme du NIST, partagé par toutes les lectures de ce client (scores et produits) :
	// au plus 5 requêtes (50 avec une clé) par fenêtre de 30 s.
	mu     sync.Mutex
	sent   []time.Time
	window time.Duration // 0 : 30 s
}

// Limit : le nombre de requêtes permises par fenêtre de 30 s.
func (n *NVD) Limit() int {
	if n.Key != "" {
		return 50
	}
	return 5
}

// wait attend qu'une requête de plus tienne dans la fenêtre, puis la compte.
func (n *NVD) wait(ctx context.Context) error {
	window := n.window
	if window == 0 {
		window = 30 * time.Second
	}
	for {
		n.mu.Lock()
		now := time.Now()
		kept := n.sent[:0]
		for _, t := range n.sent {
			if now.Sub(t) < window {
				kept = append(kept, t)
			}
		}
		n.sent = kept
		if len(n.sent) < n.Limit() {
			n.sent = append(n.sent, now)
			n.mu.Unlock()
			return nil
		}
		delay := window - now.Sub(n.sent[0])
		n.mu.Unlock()
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// NewNVD renvoie un client NVD ; une adresse vide prend celle par défaut.
func NewNVD(u, key, version string) *NVD {
	if u == "" {
		u = DefaultNVDURL
	}
	return &NVD{HTTP: &http.Client{Timeout: 30 * time.Second}, URL: u, Key: key, UA: "argonis/" + version}
}

// Batch est le nombre de CVE demandées par passage : la limite publique du NIST est
// de 5 requêtes par 30 s sans clé.
func (n *NVD) Batch() int {
	if n.Key != "" {
		return 40
	}
	return 5
}

// CVSS est le score d'une CVE selon le NIST. Score nul : pas encore analysée.
type CVSS struct {
	CVE      string
	Severity string // CRITICAL, HIGH, MEDIUM, LOW
	Score    float64
	Vector   string
	// Description : description anglaise de la CVE, qui sert de résumé aux fiches qui n'en ont pas.
	Description string
}

// ErrRateLimited : le NIST limite le débit (HTTP 429), attendu à chaque tour sans clé.
var ErrRateLimited = errors.New("HTTP 429 (débit limité)")

// statusError : l'erreur d'une réponse du NIST autre que 200 ; un 429 se reconnaît (ErrRateLimited).
func statusError(cve string, code int) error {
	if code == http.StatusTooManyRequests {
		return fmt.Errorf("NVD %s : %w", cve, ErrRateLimited)
	}
	return fmt.Errorf("NVD %s : HTTP %d", cve, code)
}

// Score renvoie le score CVSS le plus récent (v4, v3.1, v3.0, puis v2) d'une CVE.
func (n *NVD) Score(ctx context.Context, cve string) (CVSS, error) {
	if err := n.wait(ctx); err != nil {
		return CVSS{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.URL+"?cveId="+url.QueryEscape(cve), http.NoBody)
	if err != nil {
		return CVSS{}, err
	}
	req.Header.Set("User-Agent", n.UA)
	if n.Key != "" {
		req.Header.Set("apiKey", n.Key)
	}
	res, err := n.HTTP.Do(req)
	if err != nil {
		return CVSS{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return CVSS{}, statusError(cve, res.StatusCode)
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					V40 []nvdMetric `json:"cvssMetricV40"`
					V31 []nvdMetric `json:"cvssMetricV31"`
					V30 []nvdMetric `json:"cvssMetricV30"`
					V2  []nvdMetric `json:"cvssMetricV2"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&doc); err != nil {
		return CVSS{}, fmt.Errorf("NVD %s : %w", cve, err)
	}
	out := CVSS{CVE: cve}
	if len(doc.Vulnerabilities) == 0 {
		return out, nil
	}
	for _, d := range doc.Vulnerabilities[0].CVE.Descriptions {
		if d.Lang == "en" {
			out.Description = d.Value
			break
		}
	}
	m := doc.Vulnerabilities[0].CVE.Metrics
	for _, set := range [][]nvdMetric{m.V40, m.V31, m.V30, m.V2} {
		if len(set) > 0 {
			pick := primary(set)
			out.Score, out.Vector = pick.CVSSData.BaseScore, pick.CVSSData.Vector
			out.Severity = strings.ToUpper(cmp.Or(pick.CVSSData.BaseSeverity, pick.BaseSeverity))
			break
		}
	}
	return out, nil
}

// nvdMetric est une mesure CVSS d'une fiche du NIST.
type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		Vector       string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // v2 : à côté de cvssData
}

// primary choisit la mesure du NIST (Primary), sinon la première (celle de l'éditeur).
func primary(set []nvdMetric) nvdMetric {
	for _, x := range set {
		if x.Type == "Primary" {
			return x
		}
	}
	return set[0]
}
