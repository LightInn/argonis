// Package update télécharge la dernière release d'Argonis sur GitHub, en vérifie la
// somme SHA-256 et remplace le binaire installé.
package update

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Client interroge l'API des releases GitHub.
type Client struct {
	Repo  string // propriétaire/dépôt
	API   string // https://api.github.com
	Token string // facultatif : relève la limite de l'API GitHub (ou donne accès à un fork privé)
	HTTP  *http.Client
}

// New renvoie un client pour le dépôt d'Argonis.
func New(token string) *Client {
	return &Client{
		Repo: "LightInn/argonis", API: "https://api.github.com", Token: token,
		HTTP: &http.Client{Timeout: 10 * time.Minute},
	}
}

// Release est une version publiée.
type Release struct {
	Tag    string
	Assets map[string]string // nom du fichier -> URL d'API
	Notes  string            // texte de la release (changelog)
	Date   string            // date de publication, RFC3339
}

func (c *Client) get(ctx context.Context, url, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "argonis-update")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		hint := ""
		switch resp.StatusCode {
		case http.StatusForbidden, http.StatusTooManyRequests:
			hint = " (limite de l'API GitHub atteinte ? renseignez ARGONIS_GITHUB_TOKEN dans /etc/argonis/collector.env)"
		case http.StatusNotFound, http.StatusUnauthorized:
			hint = " (fork privé ? renseignez ARGONIS_GITHUB_TOKEN dans /etc/argonis/collector.env)"
		}
		return nil, fmt.Errorf("GitHub a répondu %s%s", resp.Status, hint)
	}
	return resp, nil
}

// Find renvoie la release demandée : "" ou "latest" pour la dernière.
func (c *Client) Find(ctx context.Context, tag string) (Release, error) {
	url := c.API + "/repos/" + c.Repo + "/releases/latest"
	if tag != "" && tag != "latest" {
		url = c.API + "/repos/" + c.Repo + "/releases/tags/" + tag
	}
	resp, err := c.get(ctx, url, "application/vnd.github+json")
	if err != nil {
		return Release{}, err
	}
	defer resp.Body.Close()
	var raw struct {
		Tag    string `json:"tag_name"`
		Body   string `json:"body"`
		Date   string `json:"published_at"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return Release{}, fmt.Errorf("réponse de GitHub illisible: %w", err)
	}
	if raw.Tag == "" {
		return Release{}, errors.New("release sans version")
	}
	r := Release{Tag: raw.Tag, Assets: map[string]string{}, Notes: raw.Body, Date: raw.Date}
	for _, a := range raw.Assets {
		r.Assets[a.Name] = a.URL
	}
	return r, nil
}

var semver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(.*)$`)

func parse(v string) (n [3]int, suffix string, ok bool) {
	m := semver.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return n, "", false
	}
	for i := 0; i < 3; i++ {
		n[i], _ = strconv.Atoi(m[i+1])
	}
	return n, m[4], true
}

// Newer indique si latest est plus récente que current. Une version inconnue (dev) ou
// compilée localement (suffixe -local) est toujours considérée comme plus ancienne.
func Newer(current, latest string) bool {
	l, _, ok := parse(latest)
	if !ok {
		return false
	}
	c, suffix, ok := parse(current)
	if !ok {
		return true
	}
	if c == l {
		return suffix != "" // 0.2.1-local < 0.2.1
	}
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

// Download récupère l'archive de la release, vérifie sa somme et renvoie le chemin du
// binaire extrait dans dir.
func (c *Client) Download(ctx context.Context, rel Release, dir string) (string, error) {
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("architecture non prise en charge : %s", arch)
	}
	name := fmt.Sprintf("argonis_%s_linux_%s.tar.gz", rel.Tag, arch)
	archiveURL, sumsURL := rel.Assets[name], rel.Assets["SHA256SUMS"]
	if archiveURL == "" || sumsURL == "" {
		return "", fmt.Errorf("%s ou SHA256SUMS absent de la release %s", name, rel.Tag)
	}
	sums, err := c.fetchBytes(ctx, sumsURL, 1<<20)
	if err != nil {
		return "", fmt.Errorf("SHA256SUMS: %w", err)
	}
	want := ""
	for _, line := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(line); len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			want = strings.ToLower(f[0])
		}
	}
	if want == "" {
		return "", fmt.Errorf("pas de somme pour %s", name)
	}
	resp, err := c.get(ctx, archiveURL, "application/octet-stream")
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	defer resp.Body.Close()
	archive := filepath.Join(dir, name)
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 512<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("somme SHA-256 invalide pour %s : téléchargement corrompu ou altéré", name)
	}
	return extractBinary(archive, filepath.Join(dir, "argonis"))
}

func (c *Client) fetchBytes(ctx context.Context, url string, limit int64) ([]byte, error) {
	resp, err := c.get(ctx, url, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

// extractBinary sort le fichier "<dossier>/argonis" de l'archive.
func extractBinary(archive, dest string) (string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }() // lecture seule : la fermeture n'a rien à signaler
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return "", errors.New("binaire argonis absent de l'archive")
		}
		if err != nil {
			return "", err
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != "argonis" || strings.Count(strings.Trim(h.Name, "/"), "/") != 1 {
			continue
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // G302 : c'est un exécutable
		if err != nil {
			return "", err
		}
		_, err = io.Copy(out, io.LimitReader(tr, 512<<20))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		return dest, err
	}
}

// Install remplace target par le binaire src, de façon atomique : le service en cours
// continue de tourner sur l'ancien fichier jusqu'au redémarrage.
func Install(src, target string) error {
	tmp := target + ".new"
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()                                       // lecture seule : la fermeture n'a rien à signaler
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // G302 : c'est un exécutable
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err = errors.Join(err, out.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, target); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}

// Stale dit si le processus pid ("self" pour celui-ci) tourne sur un binaire remplacé
// depuis son lancement : le noyau marque alors son exécutable « (deleted) ». C'est le
// cas d'un service qui n'a pas été redémarré après une mise à jour.
func Stale(pid string) bool {
	exe, err := os.Readlink("/proc/" + pid + "/exe")
	return err == nil && strings.HasSuffix(exe, " (deleted)")
}

// Note est une entrée du changelog : une release et son texte.
type Note struct {
	Tag   string `json:"tag"`
	Date  string `json:"date"`
	Notes string `json:"notes"`
}

// Recent renvoie les dernières releases publiées (changelog), la plus récente d'abord.
func (c *Client) Recent(ctx context.Context, n int) ([]Note, error) {
	resp, err := c.get(ctx, fmt.Sprintf("%s/repos/%s/releases?per_page=%d", c.API, c.Repo, n), "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw []struct {
		Tag   string `json:"tag_name"`
		Body  string `json:"body"`
		Date  string `json:"published_at"`
		Draft bool   `json:"draft"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("réponse de GitHub illisible: %w", err)
	}
	var out []Note
	for _, r := range raw {
		if r.Tag != "" && !r.Draft {
			out = append(out, Note{Tag: r.Tag, Notes: r.Body, Date: r.Date})
		}
	}
	return out, nil
}

// Official indique une version publiée (0.3.1) : ni compilée localement, ni de développement.
func Official(v string) bool {
	_, suffix, ok := parse(v)
	return ok && suffix == ""
}
