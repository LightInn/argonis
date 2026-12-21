package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultEOLURL est l'API d'endoflife.date : une liste de branches par produit
// (« /postgresql.json »).
const DefaultEOLURL = "https://endoflife.date/api"

// EOLCycle est une branche d'un produit (« 15 » pour PostgreSQL) et sa fin de support.
type EOLCycle struct {
	Cycle  string
	EOL    time.Time // fin de support annoncée (zéro : pas de date)
	Ended  bool      // plus maintenue, sans date (« eol: true »)
	Latest string    // dernière version publiée de la branche
	// Extended : fin du support étendu (« extendedSupport ») : pour Debian, ELTS (payant, après
	// la LTS que compte EOL) ; pour Ubuntu, ESM (Ubuntu Pro, après la maintenance standard).
	// Zéro : aucun, ou pas de date.
	Extended time.Time
}

// EOL lit les fins de support sur endoflife.date.
type EOL struct {
	c   *Client
	URL string
}

// NewEOL renvoie un client endoflife.date ; une adresse vide prend celle par défaut.
func NewEOL(u, version string) *EOL {
	if u == "" {
		u = DefaultEOLURL
	}
	return &EOL{c: &Client{HTTP: &http.Client{Timeout: 30 * time.Second}, UA: "argonis/" + version}, URL: strings.TrimRight(u, "/")}
}

// Cycles renvoie les branches d'un produit (« postgresql », « mongodb »…).
func (e *EOL) Cycles(ctx context.Context, product string) ([]EOLCycle, error) {
	var doc []struct {
		Cycle    any    `json:"cycle"`
		EOL      any    `json:"eol"`
		Latest   string `json:"latest"`
		Extended any    `json:"extendedSupport"`
	}
	if err := e.c.get(ctx, e.URL+"/"+url.PathEscape(product)+".json", &doc); err != nil {
		return nil, fmt.Errorf("endoflife.date %s : %w", product, err)
	}
	out := make([]EOLCycle, 0, len(doc))
	for _, d := range doc {
		c := EOLCycle{Cycle: scalar(d.Cycle), Latest: d.Latest}
		if c.Cycle == "" {
			continue
		}
		switch v := d.EOL.(type) {
		case bool:
			c.Ended = v
		case string:
			if t, err := time.Parse(time.DateOnly, v); err == nil {
				c.EOL = t
			}
		}
		if v, ok := d.Extended.(string); ok {
			c.Extended, _ = time.Parse(time.DateOnly, v)
		}
		out = append(out, c)
	}
	return out, nil
}

// scalar : une branche est parfois écrite comme un nombre (« 15 » ou 15).
func scalar(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strings.TrimSuffix(fmt.Sprintf("%g", x), ".0")
	}
	return ""
}
