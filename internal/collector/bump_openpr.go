package collector

import (
	"bytes"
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
	repos, _ := b.repos(ctx)
	var repo *BumpRepo
	for i := range repos {
		if repos[i].Name == req.Repo {
			repo = &repos[i]
		}
	}
	if repo == nil {
		return fail("dépôt %q inconnu : il n'est plus surveillé", req.Repo)
	}
	m := githubSlug.FindStringSubmatch(repo.URL)
	if m == nil {
		return fail("dépôt %q hors GitHub : Argonis n'ouvre des PR que sur GitHub", req.Repo)
	}
	owner, name := m[1], m[2]

	// La ligne doit encore être telle que le plan la montrait.
	bumps, err := b.Store.Bumps(ctx, false)
	if err != nil {
		return fail("lecture des versions impossible : %v", err)
	}
	var bm *store.Bump
	for i := range bumps {
		x := &bumps[i]
		if x.Scope == req.Repo && x.File == req.File && x.Name == req.Name && x.Current == req.Current && x.Latest == req.Latest {
			bm = x
		}
	}
	if bm == nil {
		return fail("le plan a changé depuis la demande (version ou ligne différente) : rechargez et recommencez")
	}
	prs, err := b.Store.RepoPRs(ctx)
	if err != nil {
		return fail("lecture des PR impossible : %v", err)
	}
	dep := bump.Dep{Kind: bm.Kind, Name: bm.Name, Current: bm.Current, File: bm.File}
	for _, p := range prs {
		if p.Scope != req.Repo || p.Merged {
			continue
		}
		for _, c := range p.Changes {
			if bump.Matches(bump.Change{File: c.File, Old: c.Old, New: c.New, Context: c.Context}, dep) {
				return fail("une PR modifie déjà cette ligne : #%d (%s)", p.Number, p.URL)
			}
		}
	}

	gh := &github.Client{Base: cfg.GitHubBase, Token: cfg.WriteToken}
	branch := openPRBranch(req)
	// Une PR d'Argonis déjà ouverte pour cette ligne et cette version : on la rend, on n'écrit rien.
	open, err := gh.PRs(ctx, owner, name)
	if err != nil {
		return fail("%v", err)
	}
	for _, p := range open {
		if !p.Merged && p.Branch == branch {
			return store.OpenPRResult{
				State: "ok", URL: p.URL, Number: p.Number, Existing: true, At: nowUTC(),
				Message: fmt.Sprintf("la PR #%d existe déjà pour cette ligne et cette version", p.Number),
			}
		}
	}

	base := repo.Branch
	if base == "" {
		if base, err = gh.DefaultBranch(ctx, owner, name); err != nil {
			return fail("%v", err)
		}
	}
	baseSHA, ok, err := gh.BranchSHA(ctx, owner, name, base)
	if err != nil {
		return fail("%v", err)
	}
	if !ok {
		return fail("branche %q introuvable dans %s/%s", base, owner, name)
	}
	cur, blob, err := gh.FileAt(ctx, owner, name, req.File, base)
	if err != nil {
		return fail("lecture de %s : %v", req.File, err)
	}
	want, err := rewriteOne(cur, *bm)
	if err != nil {
		return fail("%v", err)
	}

	// La branche peut exister (échec entre le commit et la PR) : si elle porte déjà exactement le
	// changement attendu, on ne recommence pas le commit.
	_, exists, err := gh.BranchSHA(ctx, owner, name, branch)
	if err != nil {
		return fail("%v", err)
	}
	if exists {
		onBranch, _, err := gh.FileAt(ctx, owner, name, req.File, branch)
		if err != nil || !bytes.Equal(onBranch, want) {
			return fail("la branche %s existe déjà avec un autre contenu : supprimez-la dans GitHub, puis recommencez", branch)
		}
	} else {
		if err := gh.CreateBranch(ctx, owner, name, branch, baseSHA); err != nil {
			return fail("%v", err)
		}
		msg := fmt.Sprintf("Mettre à jour %s %s → %s", req.Name, req.Current, req.Latest)
		if err := gh.CommitFile(ctx, owner, name, branch, req.File, want, blob, msg); err != nil {
			return fail("%v", err)
		}
	}
	title := fmt.Sprintf("Mettre à jour %s %s → %s", req.Name, req.Current, req.Latest)
	pr, err := gh.OpenPR(ctx, owner, name, branch, base, title, openPRBody(req, *bm))
	if err != nil {
		return fail("%v", err)
	}
	return store.OpenPRResult{State: "ok", URL: pr.URL, Number: pr.Number, At: nowUTC(), Message: fmt.Sprintf("PR #%d ouverte, à relire et à fusionner par vous", pr.Number)}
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
		fmt.Fprintf(&s, "Cette mise à jour fait partie de l'action « %s » : elle corrige %d faille(s)", req.ActionTitle, req.Fixes)
		if req.Exploited > 0 {
			fmt.Fprintf(&s, ", dont %d exploitée(s) en vrai (catalogue KEV)", req.Exploited)
		}
		fmt.Fprintf(&s, ". Priorité : %d/100 (%s).\n\n", req.Priority, store.PriorityLevel(req.Priority))
		shown := req.Vulns
		if len(shown) > 20 {
			shown = shown[:20]
		}
		fmt.Fprintf(&s, "Failles corrigées : %s", strings.Join(shown, ", "))
		if req.Fixes > len(shown) {
			fmt.Fprintf(&s, " et %d autre(s)", req.Fixes-len(shown))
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
