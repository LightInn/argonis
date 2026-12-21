package bump

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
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
	// TagDigests renvoie les condensats qu'un tag désigne aujourd'hui (voir tagDigests).
	TagDigests func(ctx context.Context, ref string, known string) ([]string, error)
	// Base des API (tests).
	TerraformAPI string
	GalaxyAPI    string
	GitHubAPI    string
	// ArtifactHubAPI : base de l'API ArtifactHub (tests). ArtifactHubEvery : délai minimal entre
	// deux appels (0 : 300 ms ; négatif : aucun, pour les tests).
	ArtifactHubAPI   string
	ArtifactHubEvery time.Duration

	ahMu   sync.Mutex
	ahLast time.Time
}

// ErrUnresolved : la dernière version n'a pas pu être déterminée sans risque de se tromper
// (chart introuvable ou ambigu sur ArtifactHub). Ce n'est pas une panne : rien à signaler, seulement
// « inconnue ».
var ErrUnresolved = errors.New("dernière version indéterminée")

// ErrNotPublished : une image sans hôte que Docker Hub ne connaît pas (introuvable, ou refusée sans
// identifiants). Sans condensat de registre non plus, c'est une image construite sur la machine.
var ErrNotPublished = errors.New("image introuvable dans son registre")

// NewChecker renvoie un Checker prêt à l'emploi.
func NewChecker(githubToken string) *Checker {
	return &Checker{HTTP: &http.Client{Timeout: 30 * time.Second}, GitHubToken: githubToken}
}

func (c *Checker) tfAPI() string  { return orDefault(c.TerraformAPI, "https://registry.terraform.io") }
func (c *Checker) galaxy() string { return orDefault(c.GalaxyAPI, "https://galaxy.ansible.com") }
func (c *Checker) ghAPI() string  { return orDefault(c.GitHubAPI, "https://api.github.com") }
func (c *Checker) ahAPI() string  { return orDefault(c.ArtifactHubAPI, "https://artifacthub.io") }

func orDefault(v, d string) string {
	if v != "" {
		return strings.TrimRight(v, "/")
	}
	return d
}

// Check renvoie la mise à jour disponible pour d, ou nil si la dépendance est à jour.
func (c *Checker) Check(ctx context.Context, d Dep) (*Update, error) {
	u, _, err := c.Verify(ctx, d)
	return u, err
}

// Verify est Check, mais dit aussi quand le composant est vérifiablement à jour : la version en
// cours figure parmi celles que la source publie et aucune n'est plus récente. Sans cette preuve
// (liste vide, version absente, tag flottant), upToDate reste faux : on ne sait pas.
func (c *Checker) Verify(ctx context.Context, d Dep) (u *Update, upToDate bool, err error) {
	v, err := c.Inspect(ctx, d)
	return v.Update, v.UpToDate, err
}

// Verdict est ce que la vérification sait d'un composant.
type Verdict struct {
	Update   *Update // mise à jour disponible, toutes séries confondues (nil : aucune)
	UpToDate bool    // vérifiablement à jour
	// Image à tag numéroté, tirées de la même liste de tags : InSeries, la plus récente version de
	// la même série ("" : aucune plus récente) ; SeriesUpToDate, la série est vérifiablement à jour ;
	// SeriesFloating, le tag ne fixe que le début d'une version (« 11 », « 7.2 ») et suit la
	// dernière de sa série : seul le condensat dit s'il est à jour.
	InSeries       string
	SeriesUpToDate bool
	SeriesFloating bool
}

// Inspect est Verify, avec en plus, pour une image, ce que la liste des tags dit de sa série.
func (c *Checker) Inspect(ctx context.Context, d Dep) (Verdict, error) {
	cur, ok := ParseVersion(d.Current)
	floating := !ok
	if floating && d.Kind != KindImage {
		return Verdict{}, nil // plage ou référence non versionnée : on n'y touche pas
	}
	versions, source, err := c.published(ctx, d)
	if err != nil {
		return Verdict{}, err
	}
	u := &Update{Dep: d, CheckedAt: time.Now(), SourceURL: source}
	if floating {
		// « latest » ou aucun tag : on propose la plus récente version numérotée.
		best := newestNumbered(versions)
		if best == "" {
			return Verdict{}, nil
		}
		u.Latest, u.Floating, u.Type = best, true, Other
		c.fillNotes(ctx, u, Version{})
		return Verdict{Update: u}, nil
	}
	var v Verdict
	if d.Kind == KindImage {
		v.InSeries, _ = NewestInSeries(cur, versions)
		v.SeriesUpToDate = v.InSeries == "" && publishes(versions, cur)
		v.SeriesFloating = FloatsInSeries(cur, versions)
	}
	latest, ok := newest(cur, versions, d.Kind == KindImage)
	if !ok {
		v.UpToDate = publishes(versions, cur)
		return v, nil
	}
	lv, _ := ParseVersion(latest)
	u.Latest = formatLike(cur, lv, d.Kind == KindImage, latest)
	u.Type = UpdateType(cur, lv)
	c.fillNotes(ctx, u, cur)
	v.Update = u
	return v, nil
}

// publishes dit si la source publie exactement la version cur.
func publishes(versions []string, cur Version) bool {
	for _, t := range versions {
		if v, ok := ParseVersion(t); ok && Compare(v, cur) == 0 && v.Suffix == cur.Suffix {
			return true
		}
	}
	return false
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
		parts[i] = strconv.Itoa(latest.Nums[i])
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
		if notPublished(err) && hostless(d.Name) {
			return nil, "", fmt.Errorf("%s : %w (%w)", d.Name, ErrNotPublished, err)
		}
		return nil, "", fmt.Errorf("%s : %w", d.Name, err)
	}
	return tags, c.imageSource(ctx, d.Name+":"+d.Current), nil
}

// hostless : le nom d'image ne désigne aucun registre (« postiz-custom », « bitnami/redis ») : il
// serait cherché sur Docker Hub. Un registre nommé (ghcr.io…) qui refuse est un registre privé
// sans identifiants, à signaler comme tel.
func hostless(image string) bool {
	host, _, ok := strings.Cut(image, "/")
	return !ok || (!strings.ContainsAny(host, ".:") && host != "localhost")
}

// notPublished : le registre répond que l'image n'existe pas (404) ou qu'il ne la montre pas sans
// identifiants (401, 403 : c'est la réponse de Docker Hub pour un dépôt inexistant).
func notPublished(err error) bool {
	var te *transport.Error
	if !errors.As(err, &te) {
		return false
	}
	switch te.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return true
	}
	return false
}

// published renvoie les versions publiées d'un composant et l'adresse de son projet.
func (c *Checker) published(ctx context.Context, d Dep) (versions []string, source string, err error) {
	switch d.Kind {
	case KindImage:
		return c.imageTags(ctx, d)
	case KindHelm:
		return c.helmVersions(ctx, d)
	case KindProvider:
		return c.terraformVersions(ctx, blockProviders, providerPath(d.Name), "versions")
	case KindModule:
		return c.terraformVersions(ctx, "modules", d.Name, "versions")
	case KindCollection:
		versions, err = c.collectionVersions(ctx, d.Name)
		return versions, "", err
	case KindRole:
		return c.roleVersions(ctx, d.Name)
	case KindAction:
		versions, err = c.githubTags(ctx, d.Name)
		return versions, "https://github.com/" + d.Name, err
	}
	return nil, "", fmt.Errorf("genre %q inconnu", d.Kind)
}

// newestNumbered est la plus récente version stable et numérotée (au moins x.y), "" sinon.
func newestNumbered(versions []string) string {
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
	return bestRaw
}

// imageSource lit l'étiquette OCI qui désigne le dépôt du projet.
func (c *Checker) imageSource(ctx context.Context, ref string) string {
	labels := c.Labels
	if labels == nil {
		labels = c.remoteLabels
	}
	return labels(ctx, ref)["org.opencontainers.image.source"]
}

// remoteLabels lit les étiquettes d'une image dans son registre (nil si illisible).
func (c *Checker) remoteLabels(ctx context.Context, ref string) map[string]string {
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil
	}
	img, err := remote.Image(r, remote.WithContext(ctx), remote.WithAuthFromKeychain(c.keychain()))
	if err != nil {
		return nil
	}
	cfg, err := img.ConfigFile()
	if err != nil || cfg == nil {
		return nil
	}
	return cfg.Config.Labels
}

// PointsTo dit si le tag ref (« vaultwarden/server:latest ») désigne encore, dans son registre,
// l'image de condensat digest : c'est la seule façon de savoir si un tag flottant est à jour,
// puisqu'il ne porte aucune version à comparer.
func (c *Checker) PointsTo(ctx context.Context, ref, digest string) (bool, error) {
	digests := c.TagDigests
	if digests == nil {
		digests = c.tagDigests
	}
	ds, err := digests(ctx, ref, digest)
	if err != nil {
		return false, fmt.Errorf("%s : %w", ref, err)
	}
	return slices.Contains(ds, digest), nil
}

// tagDigests : le condensat que le tag désigne (index multi-architecture ou manifeste) et, s'il
// diffère de known, ceux de chaque plateforme de l'index : selon sa version, Docker retient l'un
// ou l'autre pour l'image locale. La première question est un HEAD, que les registres ne
// décomptent pas des quotas de téléchargement.
func (c *Checker) tagDigests(ctx context.Context, ref, known string) ([]string, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return nil, err
	}
	opts := []remote.Option{remote.WithContext(ctx), remote.WithAuthFromKeychain(c.keychain())}
	head, err := remote.Head(r, opts...)
	if err != nil {
		return nil, err
	}
	out := []string{head.Digest.String()}
	if out[0] == known || !head.MediaType.IsIndex() {
		return out, nil
	}
	desc, err := remote.Get(r, opts...)
	if err != nil {
		return nil, err
	}
	idx, err := desc.ImageIndex()
	if err != nil {
		return nil, err
	}
	man, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	for _, m := range man.Manifests {
		out = append(out, m.Digest.String())
	}
	return out, nil
}

// ---- Helm ----

func (c *Checker) helmVersions(ctx context.Context, d Dep) ([]string, string, error) {
	if d.Registry == "" {
		return c.artifactHubVersions(ctx, d)
	}
	if strings.HasPrefix(d.Registry, "oci://") {
		repo := strings.TrimPrefix(strings.TrimRight(d.Registry, "/"), "oci://") + "/" + d.Name
		return c.imageTags(ctx, Dep{Name: repo, Current: d.Current})
	}
	raw, err := c.get(ctx, strings.TrimRight(d.Registry, "/")+"/index.yaml", nil)
	if err != nil {
		return nil, "", err
	}
	var idx struct {
		Entries map[string][]helmEntry `yaml:"entries"`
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
		source = cmp.Or(source, e.githubSource())
	}
	if len(vs) == 0 {
		return nil, "", fmt.Errorf("chart %s introuvable dans %s", d.Name, d.Registry)
	}
	return vs, source, nil
}

// helmEntry est une version d'un chart dans un index Helm.
type helmEntry struct {
	Version    string   `yaml:"version"`
	Deprecated bool     `yaml:"deprecated"`
	Sources    []string `yaml:"sources"`
	Home       string   `yaml:"home"`
}

// githubSource est la première adresse GitHub du chart (sources, puis page d'accueil).
func (e helmEntry) githubSource() string {
	for _, s := range append(slices.Clone(e.Sources), e.Home) {
		if strings.Contains(s, "github.com/") {
			return s
		}
	}
	return ""
}

// ---- Terraform / OpenTofu ----

// tfVersions est la liste des versions d'un fournisseur ou d'un module du registre.
type tfVersions struct {
	Versions []struct {
		Version string `json:"version"`
	} `json:"versions"`
}

func (r tfVersions) list() []string {
	out := make([]string, 0, len(r.Versions))
	for _, v := range r.Versions {
		out = append(out, v.Version)
	}
	return out
}

// terraformList lit la réponse « versions » du registre : directe pour un fournisseur,
// par module sinon.
func terraformList(kind string, raw []byte) ([]string, error) {
	if kind == blockProviders {
		var r tfVersions
		err := json.Unmarshal(raw, &r)
		return r.list(), err
	}
	var r struct {
		Modules []tfVersions `json:"modules"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	var vs []string
	for _, m := range r.Modules {
		vs = append(vs, m.list()...)
	}
	return vs, nil
}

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
	vs, err := terraformList(kind, raw)
	if err != nil {
		return nil, "", err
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
	var rels []ghRelease
	if json.Unmarshal(raw, &rels) != nil {
		return
	}
	latest, _ := ParseVersion(u.Latest)
	var notes []releaseNote
	for _, r := range rels {
		v, ok := r.version()
		if !ok || (len(cur.Nums) > 0 && Compare(v, cur) <= 0) || Compare(v, latest) > 0 {
			continue
		}
		if Compare(v, latest) == 0 {
			u.URL = r.URL
		}
		notes = append(notes, releaseNote{v, "## " + r.Tag + "\n" + strings.TrimSpace(r.Body)})
	}
	u.Notes = joinNotes(notes)
	if u.URL == "" {
		u.URL = u.SourceURL + "/releases"
	}
}

// ghRelease est une publication GitHub.
type ghRelease struct {
	Tag        string `json:"tag_name"`
	Name       string `json:"name"`
	Body       string `json:"body"`
	URL        string `json:"html_url"`
	Prerelease bool   `json:"prerelease"`
}

// version lit la version stable d'une publication. « helm-chart-1.2.3 »,
// « release/v1.2.3 » : on garde la fin numérique.
func (r ghRelease) version() (Version, bool) {
	if r.Prerelease {
		return Version{}, false
	}
	tag := r.Tag
	if i := strings.LastIndexAny(tag, "-/@"); i >= 0 && !strings.HasPrefix(tag[i+1:], "v") {
		if _, ok := ParseVersion(tag[i+1:]); ok {
			tag = tag[i+1:]
		}
	}
	v, ok := ParseVersion(tag)
	return v, ok && v.Stable()
}

// releaseNote est le texte d'une publication, rangé par version.
type releaseNote struct {
	v    Version
	text string
}

// joinNotes assemble les notes, la plus récente d'abord, en s'arrêtant vers 8 000 caractères.
func joinNotes(notes []releaseNote) string {
	sort.Slice(notes, func(i, j int) bool { return Compare(notes[i].v, notes[j].v) > 0 })
	var sb strings.Builder
	for _, n := range notes {
		if sb.Len() > 8000 {
			sb.WriteString("\n… (suite dans les notes de version du projet)")
			break
		}
		sb.WriteString(n.text + "\n\n")
	}
	return strings.TrimSpace(sb.String())
}

func (c *Checker) get(ctx context.Context, u string, h map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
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

// ---- ArtifactHub (charts dont on ne connaît pas le dépôt) ----

// artifactHubVersions cherche un chart par son nom seul. Plusieurs dépôts publient des charts
// homonymes : on ne retient que les paquets qui publient exactement la version qui tourne, et
// seulement si tous s'accordent sur la dernière version. Sinon la réponse est « indéterminée »,
// jamais un choix au hasard.
func (c *Checker) artifactHubVersions(ctx context.Context, d Dep) ([]string, string, error) {
	cur, ok := ParseVersion(d.Current)
	if !ok || generic(cur) {
		return nil, "", fmt.Errorf("chart %s : version %q trop peu distinctive : %w", d.Name, d.Current, ErrUnresolved)
	}
	pkgs, err := c.ahSearch(ctx, d.Name)
	if err != nil {
		return nil, "", err
	}
	var match []string // versions du paquet retenu
	best := ""
	for _, p := range pkgs {
		vs, err := c.ahVersions(ctx, p, cur)
		if err != nil {
			return nil, "", err
		}
		if vs == nil {
			continue
		}
		top := highest(vs)
		if match != nil && top != best {
			return nil, "", fmt.Errorf("chart %s : plusieurs paquets ArtifactHub publient la version %s avec des dernières versions différentes : %w", d.Name, d.Current, ErrUnresolved)
		}
		if match == nil || Compare(mustParse(top), mustParse(best)) > 0 {
			match, best = vs, top
		}
	}
	if match == nil {
		return nil, "", fmt.Errorf("chart %s %s : aucun paquet ArtifactHub ne le publie : %w", d.Name, d.Current, ErrUnresolved)
	}
	return match, "", nil
}

// ahPackage est un résultat de recherche ArtifactHub.
type ahPackage struct {
	Name       string `json:"name"`
	Normalized string `json:"normalized_name"`
	Stars      int    `json:"stars"`
	Repository struct {
		Name string `json:"name"`
	} `json:"repository"`
}

// ahSearch cherche les charts de ce nom exact, les plus suivis d'abord (les plus probables),
// quinze au plus : le nombre d'appels est borné.
func (c *Checker) ahSearch(ctx context.Context, chart string) ([]ahPackage, error) {
	raw, err := c.ahGet(ctx, fmt.Sprintf("%s/api/v1/packages/search?ts_query_web=%s&kind=0&limit=60&facets=false", c.ahAPI(), url.QueryEscape(chart)))
	if err != nil {
		return nil, err
	}
	var found struct {
		Packages []ahPackage `json:"packages"`
	}
	if err := json.Unmarshal(raw, &found); err != nil {
		return nil, fmt.Errorf("ArtifactHub illisible : %w", err)
	}
	sort.SliceStable(found.Packages, func(i, j int) bool { return found.Packages[i].Stars > found.Packages[j].Stars })
	var out []ahPackage
	for _, p := range found.Packages {
		if strings.EqualFold(p.Name, chart) && p.Repository.Name != "" && len(out) < 15 {
			out = append(out, p)
		}
	}
	return out, nil
}

// ahVersions renvoie les versions stables d'un paquet, ou nil s'il ne publie pas cur
// (ou s'il a été retiré entre la recherche et la lecture).
func (c *Checker) ahVersions(ctx context.Context, p ahPackage, cur Version) ([]string, error) {
	pkg := orDefault(p.Normalized, strings.ToLower(p.Name))
	raw, err := c.ahGet(ctx, fmt.Sprintf("%s/api/v1/packages/helm/%s/%s", c.ahAPI(), url.PathEscape(p.Repository.Name), url.PathEscape(pkg)))
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return nil, nil
		}
		return nil, err
	}
	var det struct {
		Versions []struct {
			Version    string `json:"version"`
			Prerelease bool   `json:"prerelease"`
		} `json:"available_versions"`
	}
	_ = json.Unmarshal(raw, &det) // illisible : aucune version, donc paquet écarté
	var vs []string
	has := false
	for _, v := range det.Versions {
		if v.Prerelease {
			continue
		}
		vs = append(vs, v.Version)
		if pv, ok := ParseVersion(v.Version); ok && Compare(pv, cur) == 0 {
			has = true
		}
	}
	if !has {
		return nil, nil
	}
	return vs, nil
}

// generic : « 0.0.1 » (ou « 40.1.3_up40.1.0 », illisible) est trop générique pour
// reconnaître un chart par son seul nom.
func generic(v Version) bool { return len(v.Nums) >= 2 && v.Nums[0] == 0 && v.Nums[1] == 0 }

func mustParse(s string) Version { v, _ := ParseVersion(s); return v }

// highest : la plus haute version stable de la liste.
func highest(vs []string) string {
	best, raw := Version{}, ""
	for _, t := range vs {
		if v, ok := ParseVersion(t); ok && v.Stable() && v.Suffix == "" && (raw == "" || Compare(v, best) > 0) {
			best, raw = v, t
		}
	}
	return raw
}

// ahGet limite le rythme des appels : l'API publique d'ArtifactHub est partagée.
func (c *Checker) ahGet(ctx context.Context, u string) ([]byte, error) {
	every := c.ArtifactHubEvery
	if every == 0 {
		every = 300 * time.Millisecond
	}
	if every > 0 {
		c.ahMu.Lock()
		wait := time.Until(c.ahLast.Add(every))
		if wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				c.ahMu.Unlock()
				return nil, ctx.Err()
			}
		}
		c.ahLast = time.Now()
		c.ahMu.Unlock()
	}
	return c.get(ctx, u, nil)
}
