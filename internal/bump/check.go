package bump

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"gopkg.in/yaml.v3"
)

// Checker cherche la dernière version d'un composant auprès de son registre.
type Checker struct {
	HTTP        *http.Client
	GitHubToken string // facultatif : relève la limite de l'API GitHub
	// Keychain : identifiants des registres privés (nil : ~/.docker/config.json seulement).
	Keychain authn.Keychain

	// Remplaçables dans les tests.
	ListTags func(ctx context.Context, repo string) ([]string, error)
	// Labels renvoie les étiquettes OCI d'une image (source du projet).
	Labels func(ctx context.Context, ref string) map[string]string
	// Base des API (tests).
	TerraformAPI string
	GalaxyAPI    string
	GitHubAPI    string
}

// NewChecker renvoie un Checker prêt à l'emploi.
func NewChecker(githubToken string) *Checker {
	return &Checker{HTTP: &http.Client{Timeout: 30 * time.Second}, GitHubToken: githubToken}
}

func (c *Checker) tfAPI() string  { return orDefault(c.TerraformAPI, "https://registry.terraform.io") }
func (c *Checker) galaxy() string { return orDefault(c.GalaxyAPI, "https://galaxy.ansible.com") }
func (c *Checker) ghAPI() string  { return orDefault(c.GitHubAPI, "https://api.github.com") }

func orDefault(v, d string) string {
	if v != "" {
		return strings.TrimRight(v, "/")
	}
	return d
}

// Check renvoie la mise à jour disponible pour d, ou nil si la dépendance est à jour.
func (c *Checker) Check(ctx context.Context, d Dep) (*Update, error) {
	cur, ok := ParseVersion(d.Current)
	floating := !ok
	if floating && d.Kind != KindImage {
		return nil, nil // plage ou référence non versionnée : on n'y touche pas
	}
	var versions []string
	var source string
	var err error
	switch d.Kind {
	case KindImage:
		versions, source, err = c.imageTags(ctx, d)
	case KindHelm:
		versions, source, err = c.helmVersions(ctx, d)
	case KindProvider:
		versions, source, err = c.terraformVersions(ctx, "providers", providerPath(d.Name), "versions")
	case KindModule:
		versions, source, err = c.terraformVersions(ctx, "modules", d.Name, "versions")
	case KindCollection:
		versions, err = c.collectionVersions(ctx, d.Name)
		source = ""
	case KindRole:
		versions, source, err = c.roleVersions(ctx, d.Name)
	case KindAction:
		versions, err = c.githubTags(ctx, d.Name)
		source = "https://github.com/" + d.Name
	default:
		return nil, fmt.Errorf("genre %q inconnu", d.Kind)
	}
	if err != nil {
		return nil, err
	}

	u := &Update{Dep: d, CheckedAt: time.Now(), SourceURL: source}
	if floating {
		// « latest » ou aucun tag : on propose la plus récente version numérotée.
		var best Version
		bestRaw := ""
		for _, t := range versions {
			v, ok := ParseVersion(t)
			if !ok || !v.Stable() || v.Suffix != "" || len(v.Nums) < 2 {
				continue
			}
			if bestRaw == "" || Compare(v, best) > 0 {
				best, bestRaw = v, t
			}
		}
		if bestRaw == "" {
			return nil, nil
		}
		u.Latest, u.Floating, u.Type = bestRaw, true, Other
		c.fillNotes(ctx, u, Version{})
		return u, nil
	}
	latest, ok := newest(cur, versions, d.Kind == KindImage)
	if !ok {
		return nil, nil
	}
	lv, _ := ParseVersion(latest)
	u.Latest = formatLike(cur, lv, d.Kind == KindImage, latest)
	u.Type = UpdateType(cur, lv)
	c.fillNotes(ctx, u, cur)
	return u, nil
}

// newest choisit la version stable la plus récente. Pour les images, la variante
// (suffixe) et la précision du tag doivent rester les mêmes.
func newest(cur Version, candidates []string, image bool) (string, bool) {
	if image {
		return Newest(cur, candidates)
	}
	best, bestRaw := cur, ""
	for _, c := range candidates {
		v, ok := ParseVersion(c)
		if !ok || !v.Stable() || v.Suffix != "" {
			continue
		}
		if Compare(v, best) > 0 {
			best, bestRaw = v, c
		}
	}
	return bestRaw, bestRaw != ""
}

// formatLike écrit la nouvelle version avec la précision et le préfixe de l'ancienne
// (« ~> 5.0 » devient « ~> 6.1 », « v4 » devient « v5 »).
func formatLike(cur, latest Version, image bool, raw string) string {
	if image {
		return raw
	}
	n := min(len(cur.Nums), len(latest.Nums))
	if n == 0 {
		return raw
	}
	parts := make([]string, n)
	for i := range n {
		parts[i] = fmt.Sprint(latest.Nums[i])
	}
	return cur.Prefix + strings.Join(parts, ".")
}

// ---- images ----

func (c *Checker) imageTags(ctx context.Context, d Dep) ([]string, string, error) {
	listTags := c.ListTags
	if listTags == nil {
		listTags = func(ctx context.Context, repo string) ([]string, error) {
			r, err := name.NewRepository(repo)
			if err != nil {
				return nil, err
			}
			return remote.List(r, remote.WithContext(ctx), remote.WithAuthFromKeychain(c.keychain()))
		}
	}
	tags, err := listTags(ctx, d.Name)
	if err != nil {
		return nil, "", fmt.Errorf("%s : %w", d.Name, err)
	}
	return tags, c.imageSource(ctx, d.Name+":"+d.Current), nil
}

// imageSource lit l'étiquette OCI qui désigne le dépôt du projet.
func (c *Checker) imageSource(ctx context.Context, ref string) string {
	var labels map[string]string
	if c.Labels != nil {
		labels = c.Labels(ctx, ref)
	} else {
		r, err := name.ParseReference(ref)
		if err != nil {
			return ""
		}
		img, err := remote.Image(r, remote.WithContext(ctx), remote.WithAuthFromKeychain(c.keychain()))
		if err != nil {
			return ""
		}
		cfg, err := img.ConfigFile()
		if err != nil || cfg == nil {
			return ""
		}
		labels = cfg.Config.Labels
	}
	return labels["org.opencontainers.image.source"]
}

// ---- Helm ----

func (c *Checker) helmVersions(ctx context.Context, d Dep) ([]string, string, error) {
	if strings.HasPrefix(d.Registry, "oci://") {
		repo := strings.TrimPrefix(strings.TrimRight(d.Registry, "/"), "oci://") + "/" + d.Name
		return c.imageTags(ctx, Dep{Name: repo, Current: d.Current})
	}
	raw, err := c.get(ctx, strings.TrimRight(d.Registry, "/")+"/index.yaml", nil)
	if err != nil {
		return nil, "", err
	}
	var idx struct {
		Entries map[string][]struct {
			Version    string   `yaml:"version"`
			Deprecated bool     `yaml:"deprecated"`
			Sources    []string `yaml:"sources"`
			Home       string   `yaml:"home"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(raw, &idx); err != nil {
		return nil, "", fmt.Errorf("index Helm illisible : %w", err)
	}
	var vs []string
	source := ""
	for _, e := range idx.Entries[d.Name] {
		if e.Deprecated {
			continue
		}
		vs = append(vs, e.Version)
		if source == "" {
			for _, s := range append(append([]string{}, e.Sources...), e.Home) {
				if strings.Contains(s, "github.com/") {
					source = s
					break
				}
			}
		}
	}
	if len(vs) == 0 {
		return nil, "", fmt.Errorf("chart %s introuvable dans %s", d.Name, d.Registry)
	}
	return vs, source, nil
}

// ---- Terraform / OpenTofu ----

func providerPath(src string) string {
	parts := strings.Split(src, "/")
	if len(parts) == 3 { // hôte/espace/nom
		return parts[1] + "/" + parts[2]
	}
	return src
}

func (c *Checker) terraformVersions(ctx context.Context, kind, path, last string) ([]string, string, error) {
	raw, err := c.get(ctx, fmt.Sprintf("%s/v1/%s/%s/%s", c.tfAPI(), kind, path, last), nil)
	if err != nil {
		return nil, "", err
	}
	var vs []string
	if kind == "providers" {
		var r struct {
			Versions []struct {
				Version string `json:"version"`
			} `json:"versions"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, "", err
		}
		for _, v := range r.Versions {
			vs = append(vs, v.Version)
		}
	} else {
		var r struct {
			Modules []struct {
				Versions []struct {
					Version string `json:"version"`
				} `json:"versions"`
			} `json:"modules"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return nil, "", err
		}
		for _, m := range r.Modules {
			for _, v := range m.Versions {
				vs = append(vs, v.Version)
			}
		}
	}
	source := ""
	if det, err := c.get(ctx, fmt.Sprintf("%s/v1/%s/%s", c.tfAPI(), kind, path), nil); err == nil {
		var r struct {
			Source string `json:"source"`
		}
		if json.Unmarshal(det, &r) == nil {
			source = r.Source
		}
	}
	return vs, source, nil
}

// ---- Ansible Galaxy ----

func (c *Checker) collectionVersions(ctx context.Context, fqcn string) ([]string, error) {
	ns, n, ok := strings.Cut(fqcn, ".")
	if !ok {
		return nil, fmt.Errorf("collection %q : nom attendu « espace.nom »", fqcn)
	}
	raw, err := c.get(ctx, fmt.Sprintf("%s/api/v3/plugin/ansible/content/published/collections/index/%s/%s/versions/?limit=100&ordering=-pulp_created",
		c.galaxy(), url.PathEscape(ns), url.PathEscape(n)), nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Data []struct {
			Version string `json:"version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	var vs []string
	for _, v := range r.Data {
		vs = append(vs, v.Version)
	}
	return vs, nil
}

func (c *Checker) roleVersions(ctx context.Context, role string) ([]string, string, error) {
	ns, n, ok := strings.Cut(role, ".")
	if !ok {
		ns, n, ok = strings.Cut(role, "/")
	}
	if !ok {
		return nil, "", fmt.Errorf("rôle %q : nom attendu « espace.nom »", role)
	}
	raw, err := c.get(ctx, fmt.Sprintf("%s/api/v1/roles/?owner__username=%s&name=%s", c.galaxy(), url.QueryEscape(ns), url.QueryEscape(n)), nil)
	if err != nil {
		return nil, "", err
	}
	var r struct {
		Results []struct {
			GithubUser string `json:"github_user"`
			GithubRepo string `json:"github_repo"`
			Versions   []struct {
				Name string `json:"name"`
			} `json:"summary_fields_versions"`
			Summary struct {
				Versions []struct {
					Name string `json:"name"`
				} `json:"versions"`
			} `json:"summary_fields"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || len(r.Results) == 0 {
		return nil, "", fmt.Errorf("rôle %s introuvable", role)
	}
	var vs []string
	for _, v := range r.Results[0].Summary.Versions {
		vs = append(vs, v.Name)
	}
	src := ""
	if g := r.Results[0]; g.GithubUser != "" {
		src = "https://github.com/" + g.GithubUser + "/" + g.GithubRepo
	}
	return vs, src, nil
}

// ---- GitHub ----

func (c *Checker) githubTags(ctx context.Context, repo string) ([]string, error) {
	raw, err := c.get(ctx, fmt.Sprintf("%s/repos/%s/tags?per_page=100", c.ghAPI(), repo), c.ghHeaders())
	if err != nil {
		return nil, err
	}
	var r []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	var vs []string
	for _, t := range r {
		vs = append(vs, t.Name)
	}
	return vs, nil
}

func (c *Checker) ghHeaders() map[string]string {
	h := map[string]string{"Accept": "application/vnd.github+json"}
	if c.GitHubToken != "" {
		h["Authorization"] = "Bearer " + c.GitHubToken
	}
	return h
}

var githubRepo = regexp.MustCompile(`github\.com[/:]([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+?)(?:\.git)?(?:/|$|#)`)

// fillNotes complète la mise à jour avec les notes de version publiées sur GitHub entre
// la version actuelle et la dernière.
func (c *Checker) fillNotes(ctx context.Context, u *Update, cur Version) {
	m := githubRepo.FindStringSubmatch(u.SourceURL + "/")
	if m == nil {
		return
	}
	repo := m[1] + "/" + m[2]
	u.SourceURL = "https://github.com/" + repo
	raw, err := c.get(ctx, fmt.Sprintf("%s/repos/%s/releases?per_page=40", c.ghAPI(), repo), c.ghHeaders())
	if err != nil {
		return
	}
	var rels []struct {
		Tag        string `json:"tag_name"`
		Name       string `json:"name"`
		Body       string `json:"body"`
		URL        string `json:"html_url"`
		Prerelease bool   `json:"prerelease"`
	}
	if json.Unmarshal(raw, &rels) != nil {
		return
	}
	latest, _ := ParseVersion(u.Latest)
	type note struct {
		v    Version
		text string
	}
	var notes []note
	for _, r := range rels {
		if r.Prerelease {
			continue
		}
		tag := r.Tag
		// « helm-chart-1.2.3 », « release/v1.2.3 » : on garde la fin numérique.
		if i := strings.LastIndexAny(tag, "-/@"); i >= 0 && !strings.HasPrefix(tag[i+1:], "v") {
			if _, ok := ParseVersion(tag[i+1:]); ok {
				tag = tag[i+1:]
			}
		}
		v, ok := ParseVersion(tag)
		if !ok || !v.Stable() {
			continue
		}
		if len(cur.Nums) > 0 && Compare(v, cur) <= 0 {
			continue
		}
		if Compare(v, latest) > 0 {
			continue
		}
		if Compare(v, latest) == 0 {
			u.URL = r.URL
		}
		notes = append(notes, note{v, "## " + r.Tag + "\n" + strings.TrimSpace(r.Body)})
	}
	sort.Slice(notes, func(i, j int) bool { return Compare(notes[i].v, notes[j].v) > 0 })
	var sb strings.Builder
	for _, n := range notes {
		if sb.Len() > 8000 {
			sb.WriteString("\n… (suite dans les notes de version du projet)")
			break
		}
		sb.WriteString(n.text + "\n\n")
	}
	u.Notes = strings.TrimSpace(sb.String())
	if u.URL == "" {
		u.URL = u.SourceURL + "/releases"
	}
}

func (c *Checker) get(ctx context.Context, u string, h map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "argonis")
	for k, v := range h {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s : HTTP %d", req.URL.Host+req.URL.Path, resp.StatusCode)
	}
	return raw, nil
}

func (c *Checker) keychain() authn.Keychain {
	if c.Keychain != nil {
		return c.Keychain
	}
	return authn.DefaultKeychain
}
