package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"
)

// Liste des dépôts que le jeton GitHub en lecture peut lire : le web la demande, le collecteur
// (qui seul connaît le jeton effectif) interroge GitHub et la publie.
const (
	MetaRepoCatalogReq = "repo_catalog_request" // demande, consommée par le collecteur
	MetaRepoCatalog    = "repo_catalog"         // dernière liste (JSON RepoCatalog)
	// MetaSettingsAt : date (RFC 3339 à la nanoseconde) du dernier enregistrement de réglages.
	MetaSettingsAt = "settings_at"
)

// RepoCatalog est la liste des dépôts lisibles avec le jeton (jamais le jeton lui-même).
type RepoCatalog struct {
	At      time.Time     `json:"at"`
	Message string        `json:"message,omitempty"` // erreur de la dernière lecture (jeton refusé…)
	Repos   []CatalogRepo `json:"repos"`
	Pending bool          `json:"pending,omitempty"` // une lecture attend le collecteur
}

// CatalogRepo est un dépôt proposé à la sélection.
type CatalogRepo struct {
	FullName string `json:"full_name"` // « organisation/nom »
	Branch   string `json:"branch"`    // branche principale
	Private  bool   `json:"private"`
	// URL : adresse de clonage d'un dépôt hors GitHub (vide : https://github.com/FullName.git) ;
	// Forge le nomme pour l'affichage (« GitLab gitlab.com »).
	URL   string `json:"url,omitempty"`
	Forge string `json:"forge,omitempty"`
}

// Key désigne le dépôt dans une sélection : « organisation/nom » pour GitHub, « hôte/chemin »
// ailleurs (deux forges peuvent avoir le même « organisation/nom »).
func (r CatalogRepo) Key() string {
	if r.URL == "" {
		return strings.ToLower(r.FullName)
	}
	return RepoURLKey(r.URL)
}

// RepoURLKey : « hôte/chemin » d'une adresse de dépôt, sans schéma, « .git » ni branche.
func RepoURLKey(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	if i := strings.LastIndex(u, "@"); i > 0 && !strings.Contains(u[i:], "/") {
		u = u[:i] // @branche
	}
	return strings.TrimSuffix(strings.TrimSuffix(u, "/"), ".git")
}

// RequestRepoCatalog demande au collecteur de relire la liste des dépôts du jeton.
func (s *Store) RequestRepoCatalog(ctx context.Context) error {
	return s.SetMeta(ctx, MetaRepoCatalogReq, time.Now().UTC().Format(time.RFC3339Nano))
}

// RepoCatalog lit la dernière liste publiée, et si une lecture est en attente.
func (s *Store) RepoCatalog(ctx context.Context) RepoCatalog {
	c := RepoCatalog{Repos: []CatalogRepo{}}
	if raw, _ := s.Meta(ctx, MetaRepoCatalog); raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
		if c.Repos == nil {
			c.Repos = []CatalogRepo{}
		}
	}
	if req, _ := s.Meta(ctx, MetaRepoCatalogReq); req != "" {
		c.Pending = true
	}
	return c
}

// SetRepoCatalog publie une liste.
func (s *Store) SetRepoCatalog(ctx context.Context, c RepoCatalog) error {
	c.Pending = false
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, MetaRepoCatalog, string(raw))
}

// SeenImage est une image de conteneur présente, et si elle compte déjà comme développée par vous.
type SeenImage struct {
	Image string
	Own   bool
}

// SeenImages liste les images des conteneurs présents (pour proposer les registres à cocher).
func (s *Store) SeenImages(ctx context.Context) ([]SeenImage, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT image, MAX(own) FROM targets
		WHERE present = 1 AND kind = 'container' AND image <> '' GROUP BY image ORDER BY image`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SeenImage
	for rows.Next() {
		var im SeenImage
		if err := rows.Scan(&im.Image, &im.Own); err != nil {
			return nil, err
		}
		out = append(out, im)
	}
	return out, rows.Err()
}
