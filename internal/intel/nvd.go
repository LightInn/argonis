package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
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
}

// Score renvoie le score CVSS le plus récent (v4, v3.1, v3.0, puis v2) d'une CVE.
func (n *NVD) Score(ctx context.Context, cve string) (CVSS, error) {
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
		return CVSS{}, fmt.Errorf("NVD %s : HTTP %d", cve, res.StatusCode)
	}
	type metric struct {
		Type     string `json:"type"`
		CVSSData struct {
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
			Vector       string  `json:"vectorString"`
		} `json:"cvssData"`
		BaseSeverity string `json:"baseSeverity"` // v2 : à côté de cvssData
	}
	var doc struct {
		Vulnerabilities []struct {
			CVE struct {
				ID      string `json:"id"`
				Metrics struct {
					V40 []metric `json:"cvssMetricV40"`
					V31 []metric `json:"cvssMetricV31"`
					V30 []metric `json:"cvssMetricV30"`
					V2  []metric `json:"cvssMetricV2"`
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
	m := doc.Vulnerabilities[0].CVE.Metrics
	for _, set := range [][]metric{m.V40, m.V31, m.V30, m.V2} {
		if len(set) == 0 {
			continue
		}
		pick := set[0]
		for _, x := range set { // la fiche du NIST (Primary) l'emporte sur celle de l'éditeur
			if x.Type == "Primary" {
				pick = x
				break
			}
		}
		out.Score, out.Vector = pick.CVSSData.BaseScore, pick.CVSSData.Vector
		out.Severity = strings.ToUpper(pick.CVSSData.BaseSeverity)
		if out.Severity == "" {
			out.Severity = strings.ToUpper(pick.BaseSeverity)
		}
		break
	}
	return out, nil
}
