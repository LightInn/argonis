// Package intel récupère les signaux d'exploitation qui servent à prioriser les
// failles : le catalogue KEV de la CISA (failles exploitées en vrai) et les scores
// EPSS de FIRST (probabilité d'exploitation dans les 30 jours).
package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Adresses par défaut. Le catalogue KEV est lu sur le miroir GitHub officiel de la CISA.
const (
	DefaultKEVURL  = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://api.first.org/data/v1/epss"
)

// KEV est une entrée du catalogue des failles exploitées.
type KEV struct {
	CVE        string
	Name       string
	Vendor     string // éditeur et produit visés (« Google », « Brotli »)
	Product    string
	Added      string // AAAA-MM-JJ
	Due        string
	Ransomware bool
}

// EPSS est le score d'exploitation d'une CVE.
type EPSS struct {
	CVE        string
	Score      float64 // probabilité 0..1
	Percentile float64
	Date       string
}

// Client lit les deux sources.
type Client struct {
	HTTP    *http.Client
	KEVURL  string
	EPSSURL string
	UA      string
}

// New renvoie un client avec les adresses par défaut quand elles sont vides.
func New(kevURL, epssURL, version string) *Client {
	if kevURL == "" {
		kevURL = DefaultKEVURL
	}
	if epssURL == "" {
		epssURL = DefaultEPSSURL
	}
	return &Client{HTTP: &http.Client{Timeout: 60 * time.Second}, KEVURL: kevURL, EPSSURL: epssURL, UA: "argonis/" + version}
}

func (c *Client) get(ctx context.Context, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.UA)
	req.Header.Set("Accept", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s : HTTP %d", u, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(v)
}

// KEVCatalog télécharge le catalogue complet (environ 2 Mo).
func (c *Client) KEVCatalog(ctx context.Context) ([]KEV, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Name       string `json:"vulnerabilityName"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Added      string `json:"dateAdded"`
			Due        string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := c.get(ctx, c.KEVURL, &doc); err != nil {
		return nil, fmt.Errorf("kev: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, errors.New("kev: catalogue vide")
	}
	out := make([]KEV, 0, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		out = append(out, KEV{
			CVE: v.CVE, Name: v.Name, Vendor: v.Vendor, Product: v.Product, Added: v.Added, Due: v.Due,
			Ransomware: strings.EqualFold(v.Ransomware, "Known"),
		})
	}
	return out, nil
}

// epssBatch reste sous la limite de 2000 caractères du paramètre cve et sous la
// taille de page par défaut de l'API (100).
const epssBatch = 100

// Scores renvoie les scores EPSS des CVE demandées (celles sans score sont absentes).
func (c *Client) Scores(ctx context.Context, cves []string) ([]EPSS, error) {
	var out []EPSS
	for i := 0; i < len(cves); i += epssBatch {
		batch := cves[i:min(i+epssBatch, len(cves))]
		var doc struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
				Date       string `json:"date"`
			} `json:"data"`
		}
		u := c.EPSSURL + "?limit=" + strconv.Itoa(epssBatch) + "&cve=" + url.QueryEscape(strings.Join(batch, ","))
		if err := c.get(ctx, u, &doc); err != nil {
			return out, fmt.Errorf("epss: %w", err)
		}
		for _, d := range doc.Data {
			s, err1 := strconv.ParseFloat(d.EPSS, 64)
			p, err2 := strconv.ParseFloat(d.Percentile, 64)
			if err1 != nil || err2 != nil || s < 0 || s > 1 {
				continue
			}
			out = append(out, EPSS{CVE: d.CVE, Score: s, Percentile: p, Date: d.Date})
		}
	}
	return out, nil
}
