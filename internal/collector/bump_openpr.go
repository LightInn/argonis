package collector

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/github"
	"github.com/LightInn/argonis/internal/store"
)

// openPRTick prend la demande d'ouverture de PR déposée par le dashboard ou l'API (une seule à la
// fois) et l'exécute. Le résultat, succès ou raison du refus, est rangé pour qui l'a demandée.
func (b *Bumper) openPRTick(ctx context.Context) {
	req, ok, err := b.Store.TakeOpenPRRequest(ctx)
	if err != nil || !ok {
		return
	}
	res := b.OpenPR(ctx, req)
	_ = b.Store.SetOpenPRResult(ctx, req.Repo, req.File, req.Name, res)
	if res.State == "ok" && !res.Existing {
		b.startPRSync(ctx) // la PR d'Argonis rejoint le plan sans attendre le prochain passage
	}
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	return strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// openPRBranch : un nom reconnaissable et stable pour une même ligne et une même version cible.
func openPRBranch(req store.OpenPRRequest) string {
	name := slug(req.Name)
	if len(name) > 40 {
		name = name[:40]
	}
	return fmt.Sprintf("%s%s-%s-%s", github.BranchPrefix, name, slug(req.Latest), store.DeclKey(req.Repo, req.File, req.Name)[:6])
}

func fail(format string, a ...any) store.OpenPRResult {
	return store.OpenPRResult{State: stateError, Message: fmt.Sprintf(format, a...), At: nowUTC()}
}

// OpenPR ouvre une PR qui monte une seule ligne de version : branche « argonis/… » créée depuis la branche
// du dépôt, un commit, une PR. Jamais de fusion, jamais d'écriture sur la branche principale. Idempotent :
// une PR déjà ouverte pour cette ligne et cette version est renvoyée telle quelle.
func (b *Bumper) OpenPR(ctx context.Context, req store.OpenPRRequest) store.OpenPRResult {
	cfg := b.snapshot()
	switch {
	case !cfg.OpenPR:
		return fail("l'ouverture de PR est désactivée (réglages, Connecteurs, « Ouvrir des PR depuis Argonis »)")
	case cfg.WriteToken == "":
		return fail("aucun jeton d'écriture GitHub : créez-en un avec « Contents : Read and write » et « Pull requests : Read and write » (réglages, Connecteurs)")
	}
	job := prJob{gh: &github.Client{Base: cfg.GitHubBase, Token: cfg.WriteToken}, req: req, branch: openPRBranch(req)}
	repo, err := b.prRepo(ctx, &job)
	if err != nil {
		return fail("%v", err)
	}
	if err := b.prBump(ctx, &job); err != nil {
		return fail("%v", err)
	}
	// Une PR d'Argonis déjà ouverte pour cette ligne et cette version : on la rend, on n'écrit rien.
	if res, found, err := job.existing(ctx); err != nil || found {
		if err != nil {
			return fail("%v", err)
		}
		return res
	}
	base, err := job.push(ctx, repo.Branch)
	if err != nil {
		return fail("%v", err)
	}
	title := fmt.Sprintf("Mettre à jour %s %s → %s", req.Name, req.Current, req.Latest)
	pr, err := job.gh.OpenPR(ctx, job.owner, job.name, job.branch, base, title, openPRBody(req, job.bm))
	if err != nil {
		return fail("%v", err)
	}
	return store.OpenPRResult{State: "ok", URL: pr.URL, Number: pr.Number, At: nowUTC(), Message: fmt.Sprintf("PR #%d ouverte, à relire et à fusionner par vous", pr.Number)}
}

// prJob est une PR à ouvrir : le dépôt GitHub, la ligne à monter et la branche qui la porte.
type prJob struct {
	gh                  *github.Client
	owner, name, branch string
	req                 store.OpenPRRequest
	bm                  store.Bump
}

// prRepo retrouve le dépôt surveillé de la demande ; seul GitHub accueille des PR d'Argonis.
func (b *Bumper) prRepo(ctx context.Context, job *prJob) (BumpRepo, error) {
	repos, _ := b.repos(ctx)
	i := lastIndex(repos, func(r BumpRepo) bool { return r.Name == job.req.Repo })
	if i < 0 {
		return BumpRepo{}, fmt.Errorf("dépôt %q inconnu : il n'est plus surveillé", job.req.Repo)
	}
	m := githubSlug.FindStringSubmatch(repos[i].URL)
	if m == nil {
		return BumpRepo{}, fmt.Errorf("dépôt %q hors GitHub : Argonis n'ouvre des PR que sur GitHub", job.req.Repo)
	}
	job.owner, job.name = m[1], m[2]
	return repos[i], nil
}

// prBump vérifie que la ligne est encore telle que le plan la montrait, et qu'aucune PR
// ouverte ne la modifie déjà.
func (b *Bumper) prBump(ctx context.Context, job *prJob) error {
	req := job.req
	bumps, err := b.Store.Bumps(ctx, false)
	if err != nil {
		return fmt.Errorf("lecture des versions impossible : %w", err)
	}
	i := lastIndex(bumps, func(x store.Bump) bool {
		return x.Scope == req.Repo && x.File == req.File && x.Name == req.Name && x.Current == req.Current && x.Latest == cmp.Or(req.Beyond, req.Latest)
	})
	if i < 0 {
		return errors.New("le plan a changé depuis la demande (version ou ligne différente) : rechargez et recommencez")
	}
	job.bm = bumps[i]
	if job.bm.Latest != req.Latest {
		// La PR reste dans la série : ni la version, ni les notes de la dernière.
		job.bm.Latest, job.bm.Notes, job.bm.Type = req.Latest, "", ""
	}
	prs, err := b.Store.RepoPRs(ctx)
	if err != nil {
		return fmt.Errorf("lecture des PR impossible : %w", err)
	}
	dep := bump.Dep{Kind: job.bm.Kind, Name: job.bm.Name, Current: job.bm.Current, File: job.bm.File}
	for _, p := range prs {
		if p.Scope != req.Repo || p.Merged {
			continue
		}
		for _, c := range p.Changes {
			if bump.Matches(bump.Change{File: c.File, Old: c.Old, New: c.New, Context: c.Context}, dep) {
				return fmt.Errorf("une PR modifie déjà cette ligne : #%d (%s)", p.Number, p.URL)
			}
		}
	}
	return nil
}

// lastIndex : l'index du dernier élément qui convient, -1 sinon.
func lastIndex[T any](s []T, ok func(T) bool) int {
	for i := len(s) - 1; i >= 0; i-- {
		if ok(s[i]) {
			return i
		}
	}
	return -1
}

// existing rend la PR d'Argonis déjà ouverte depuis cette branche, s'il y en a une.
func (job *prJob) existing(ctx context.Context) (store.OpenPRResult, bool, error) {
	open, err := job.gh.PRs(ctx, job.owner, job.name)
	if err != nil {
		return store.OpenPRResult{}, false, err
	}
	for _, p := range open {
		if !p.Merged && p.Branch == job.branch {
			return store.OpenPRResult{
				State: "ok", URL: p.URL, Number: p.Number, Existing: true, At: nowUTC(),
				Message: fmt.Sprintf("la PR #%d existe déjà pour cette ligne et cette version", p.Number),
			}, true, nil
		}
	}
	return store.OpenPRResult{}, false, nil
}

// push écrit le changement sur la branche, créée depuis base (par défaut celle du dépôt),
// et rend la branche de base.
func (job *prJob) push(ctx context.Context, base string) (string, error) {
	gh, owner, name, req := job.gh, job.owner, job.name, job.req
	var err error
	if base == "" {
		if base, err = gh.DefaultBranch(ctx, owner, name); err != nil {
			return "", err
		}
	}
	baseSHA, ok, err := gh.BranchSHA(ctx, owner, name, base)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("branche %q introuvable dans %s/%s", base, owner, name)
	}
	cur, blob, err := gh.FileAt(ctx, owner, name, req.File, base)
	if err != nil {
		return "", fmt.Errorf("lecture de %s : %w", req.File, err)
	}
	want, err := rewriteOne(cur, job.bm)
	if err != nil {
		return "", err
	}
	// La branche peut exister (échec entre le commit et la PR) : si elle porte déjà exactement le
	// changement attendu, on ne recommence pas le commit.
	_, exists, err := gh.BranchSHA(ctx, owner, name, job.branch)
	if err != nil {
		return "", err
	}
	if exists {
		onBranch, _, err := gh.FileAt(ctx, owner, name, req.File, job.branch)
		if err != nil || !bytes.Equal(onBranch, want) {
			return "", fmt.Errorf("la branche %s existe déjà avec un autre contenu : supprimez-la dans GitHub, puis recommencez", job.branch)
		}
		return base, nil
	}
	if err := gh.CreateBranch(ctx, owner, name, job.branch, baseSHA); err != nil {
		return "", err
	}
	msg := fmt.Sprintf("Mettre à jour %s %s → %s", req.Name, req.Current, req.Latest)
	return base, gh.CommitFile(ctx, owner, name, job.branch, req.File, want, blob, msg)
}

// rewriteOne remplace la version de la seule ligne repérée, en réutilisant la réécriture de « bump apply ».
func rewriteOne(content []byte, b store.Bump) ([]byte, error) {
	dir, err := os.MkdirTemp("", "argonis-openpr-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }() // dossier temporaire : best effort
	path := filepath.Join(dir, filepath.FromSlash(b.File))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return nil, err
	}
	u := bump.Update{
		Dep:    bump.Dep{Kind: b.Kind, Name: b.Name, Current: b.Current, Repo: b.Repo, File: b.File, Line: b.Line, Registry: b.Registry, Constraint: b.Constraint},
		Latest: b.Latest, Type: b.Type, SourceURL: b.SourceURL, Notes: b.Notes, URL: b.URL, Floating: b.Floating,
	}
	applied, _, err := bump.Rewrite(dir, []bump.Update{u})
	if err != nil {
		return nil, err
	}
	if len(applied) != 1 {
		return nil, fmt.Errorf("la ligne %d de %s a changé dans le dépôt depuis la dernière analyse : relancez l'analyse des versions, puis recommencez", b.Line, b.File)
	}
	out, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(out, content) {
		return nil, errors.New("la réécriture n'a rien changé")
	}
	return out, nil
}

// openPRBody : ce qu'Argonis a changé et pourquoi, puis les notes de version.
func openPRBody(req store.OpenPRRequest, b store.Bump) string {
	var s strings.Builder
	fmt.Fprintf(&s, "## Pourquoi\n\nArgonis a repéré que `%s` est déclaré en `%s` alors que `%s` est publiée, et qu'aucune PR ne montait cette ligne.\n\n", req.Name, req.Current, req.Latest)
	if req.Fixes > 0 {
		fmt.Fprintf(&s, "Cette mise à jour fait partie de l'action « %s » : elle corrige %s", req.ActionTitle, count(req.Fixes, "faille", "failles"))
		if req.Exploited > 0 {
			fmt.Fprintf(&s, ", dont %s en vrai (catalogue KEV)", count(req.Exploited, "exploitée", "exploitées"))
		}
		fmt.Fprintf(&s, ". Priorité : %d/100 (%s).\n\n", req.Priority, store.PriorityLevel(req.Priority))
		shown := req.Vulns
		if len(shown) > 20 {
			shown = shown[:20]
		}
		fmt.Fprintf(&s, "Failles corrigées : %s", strings.Join(shown, ", "))
		if req.Fixes > len(shown) {
			fmt.Fprintf(&s, " et %s", count(req.Fixes-len(shown), "autre", "autres"))
		}
		s.WriteString(".\n\n")
	}
	fmt.Fprintf(&s, "## Ce qu'Argonis a changé\n\nUne seule ligne : `%s` ligne %d, `%s` → `%s`. Rien d'autre.\n\n", req.File, req.Line, req.Current, req.Latest)
	s.WriteString("Argonis n'a rien fusionné et ne fusionnera pas : relisez, vérifiez le CI, puis fusionnez vous-même. Pour refuser, fermez la PR.\n\n")
	u := bump.Update{Dep: bump.Dep{Kind: b.Kind, Name: b.Name, Current: b.Current}, Latest: b.Latest, Type: b.Type, Notes: b.Notes, URL: b.URL}
	s.WriteString(bump.PRBody([]bump.Update{u}))
	return s.String()
}

func nowUTC() time.Time { return time.Now().UTC() }
