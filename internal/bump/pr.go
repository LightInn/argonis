package bump

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Git exécute git dans dir ; le jeton GitHub passe par l'environnement, jamais par les arguments.
type Git struct {
	Dir   string
	Token string
}

func (g Git) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", g.Dir}, args...)...) //nolint:gosec // G204 : git en dur, arguments passés sans shell
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if g.Token != "" {
		cred := base64Std("x-access-token:" + g.Token)
		cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.https://github.com/.extraheader",
			"GIT_CONFIG_VALUE_0=AUTHORIZATION: basic "+cred)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s : %w : %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

var remoteRe = regexp.MustCompile(`github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?$`)

// PROptions règle l'ouverture de la demande de fusion.
type PROptions struct {
	Base   string // branche cible (défaut : branche courante)
	Branch string // branche créée (défaut : argonis/bump-AAAAMMJJ)
	Title  string
	Token  string // jeton GitHub avec droit d'écriture sur le dépôt
	API    string // https://api.github.com (tests)
}

// OpenPR crée une branche portant les modifications déjà écrites dans le dépôt, la
// pousse et ouvre la demande de fusion. Elle renvoie l'adresse de la demande.
func OpenPR(ctx context.Context, dir string, applied []Update, o PROptions) (string, error) {
	g := Git{Dir: dir, Token: o.Token}
	base := o.Base
	if base == "" {
		b, err := g.run(ctx, "rev-parse", "--abbrev-ref", "HEAD")
		if err != nil {
			return "", err
		}
		base = b
	}
	branch := cmp.Or(o.Branch, "argonis/bump-"+time.Now().Format("20060102"))
	remoteURL, err := g.run(ctx, "remote", "get-url", "origin")
	if err != nil {
		return "", err
	}
	m := remoteRe.FindStringSubmatch(strings.TrimSpace(remoteURL))
	if m == nil {
		return "", fmt.Errorf("le dépôt distant %q n'est pas un dépôt GitHub", remoteURL)
	}
	title := cmp.Or(o.Title, "Mettre à jour "+components(len(applied)))
	if err := g.pushBranch(ctx, branch, title, applied); err != nil {
		return "", err
	}
	pr := prRequest{
		api: cmp.Or(o.API, "https://api.github.com"), owner: m[1], repo: m[2], token: o.Token,
		title: title, head: branch, base: base, body: PRBody(applied),
	}
	return pr.open(ctx)
}

// pushBranch crée la branche, y commite les seuls fichiers réécrits (le reste du dépôt
// n'est pas touché) et la pousse.
func (g Git) pushBranch(ctx context.Context, branch, title string, applied []Update) error {
	if _, err := g.run(ctx, "checkout", "-B", branch); err != nil {
		return err
	}
	files := []string{"add", "--"}
	seen := map[string]bool{}
	for _, u := range applied {
		if !seen[u.File] {
			seen[u.File] = true
			files = append(files, u.File)
		}
	}
	if _, err := g.run(ctx, files...); err != nil {
		return err
	}
	if _, err := g.run(ctx, "-c", "user.name=argonis", "-c", "user.email=argonis@users.noreply.github.com", "commit", "-m", title); err != nil {
		return err
	}
	_, err := g.run(ctx, "push", "--force-with-lease", "-u", "origin", branch)
	return err
}

// prRequest est une demande de fusion à ouvrir par l'API GitHub.
type prRequest struct {
	api, owner, repo, token string
	title, head, base, body string
}

// open ouvre la demande et renvoie son adresse ; une demande déjà ouverte pour cette
// branche vient d'être mise à jour par le push.
func (p prRequest) open(ctx context.Context) (string, error) {
	body, err := json.Marshal(map[string]any{"title": p.title, "head": p.head, "base": p.base, "body": p.body})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", p.api, p.owner, p.repo), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "argonis")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		URL     string `json:"html_url"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode == http.StatusUnprocessableEntity && strings.Contains(string(raw), "already exists") {
		return fmt.Sprintf("https://github.com/%s/%s/tree/%s (demande déjà ouverte, branche mise à jour)", p.owner, p.repo, p.head), nil
	}
	if resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("GitHub a refusé la demande de fusion (HTTP %d) : %s", resp.StatusCode, out.Message)
	}
	return out.URL, nil
}

// PRBody décrit les mises à jour et reprend les notes de version.
func PRBody(applied []Update) string {
	var b strings.Builder
	b.WriteString("Mises à jour proposées par [Argonis](https://github.com/LightInn/argonis).\n\n| Composant | De | Vers | Type |\n|---|---|---|---|\n")
	for _, u := range applied {
		fmt.Fprintf(&b, "| `%s` (%s) | `%s` | `%s` | %s |\n", u.Name, u.Kind, u.Current, u.Latest, u.Type)
	}
	for _, u := range applied {
		if u.Notes == "" && u.URL == "" {
			continue
		}
		fmt.Fprintf(&b, "\n<details><summary>%s %s → %s</summary>\n\n", u.Name, u.Current, u.Latest)
		if u.URL != "" {
			fmt.Fprintf(&b, "%s\n\n", u.URL)
		}
		b.WriteString(u.Notes + "\n\n</details>\n")
	}
	if len(b.String()) > 60000 {
		return b.String()[:60000] + "\n\n… (tronqué)"
	}
	return b.String()
}

// components : « 1 composant », « 3 composants ».
func components(n int) string {
	if n > 1 {
		return fmt.Sprintf("%d composants", n)
	}
	return fmt.Sprintf("%d composant", n)
}
