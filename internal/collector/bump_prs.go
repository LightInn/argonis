package collector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/github"
	"github.com/LightInn/argonis/internal/store"
)

// expansion : les dépôts d'un groupe (github:org/*, gitlab:groupe/*, forgejo:org/*), gardés 30 min pour ne pas interroger
// GitHub à chaque tour.
type expansion struct {
	repos []groupRepo
	at    time.Time
}

// groupRepo : un dépôt d'un groupe, « organisation/nom » (sous-groupes compris), son adresse de
// clonage et sa branche principale ("" : celle du dépôt).
type groupRepo struct{ full, url, branch string }

const expansionTTL = 30 * time.Minute

var githubSlug = regexp.MustCompile(`github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?$`)

func (b *Bumper) gh() *github.Client {
	c := b.snapshot()
	return &github.Client{Base: c.GitHubBase, Token: c.Token}
}

// repos rend les dépôts à surveiller, groupes développés. Un groupe illisible garde son
// dernier résultat connu ; l'avertissement dit pourquoi.
func (b *Bumper) repos(ctx context.Context) ([]BumpRepo, []string) {
	var out []BumpRepo
	var warns []string
	seen := map[string]string{} // nom → adresse du dépôt qui le porte
	add := func(r BumpRepo) {
		switch prev, ok := seen[r.Name]; {
		case !ok:
			seen[r.Name] = r.URL
			out = append(out, r)
		case r.Group != "" && prev != r.URL:
			// Deux dépôts de même nom (deux organisations) : le premier garde le nom, l'autre
			// est dit plutôt que perdu en silence.
			warns = append(warns, fmt.Sprintf("%s : %s ignoré, un autre dépôt s'appelle déjà %s (suivez-le à part, sous un autre nom)", r.groupLabel(), r.URL, r.Name))
		}
	}
	for _, r := range b.snapshot().Repos {
		if r.Group == "" {
			add(r)
			continue
		}
		e, warn := b.expand(ctx, r)
		if warn != "" {
			warns = append(warns, warn)
		}
		for _, g := range e.repos {
			add(BumpRepo{Name: groupRepoName(r.Group, g.full), URL: g.url, Branch: cmp.Or(r.Branch, g.branch), Group: r.Group, GroupKind: r.GroupKind})
		}
	}
	return out, warns
}

// groupRepoName nomme un dépôt d'un groupe par son chemin sous le groupe : deploy pour
// plate/deploy, prod-deploy pour plate/prod/deploy. Deux sous-groupes GitLab rangent souvent un
// dépôt de même nom par environnement ; le seul dernier segment les confondrait.
func groupRepoName(group, full string) string {
	if len(full) > len(group)+1 && strings.EqualFold(full[:len(group)], group) && full[len(group)] == '/' {
		return strings.ReplaceAll(full[len(group)+1:], "/", "-")
	}
	return full[strings.LastIndex(full, "/")+1:]
}

// expand développe un groupe (github:org/*, gitlab:groupe/*, forgejo:org/*) ; le résultat est
// gardé expansionTTL. Un groupe illisible garde son dernier résultat connu, et warn dit pourquoi.
// Un dépôt créé dans le groupe est donc suivi au plus tard une demi-heure après.
func (b *Bumper) expand(ctx context.Context, r BumpRepo) (e expansion, warn string) {
	key := r.groupLabel()
	b.mu.Lock()
	e, ok := b.expanded[key]
	b.mu.Unlock()
	if ok && time.Since(e.at) <= expansionTTL {
		return e, ""
	}
	repos, err := b.groupRepos(ctx, r)
	if err != nil {
		return e, fmt.Sprintf("%s : %v", key, err)
	}
	e = expansion{repos: repos, at: time.Now()}
	b.mu.Lock()
	if b.expanded == nil {
		b.expanded = map[string]expansion{}
	}
	b.expanded[key] = e
	b.mu.Unlock()
	return e, ""
}

// groupRepos lit les dépôts d'un groupe sur sa forge. Une forge GitLab ou Forgejo doit être
// celle des réglages : c'est son jeton qui lit le groupe.
func (b *Bumper) groupRepos(ctx context.Context, r BumpRepo) ([]groupRepo, error) {
	if r.GroupKind == "" {
		names, err := b.gh().OrgRepos(ctx, r.Group)
		out := make([]groupRepo, 0, len(names))
		for _, full := range names {
			out = append(out, groupRepo{full: full, url: "https://github.com/" + full + ".git"})
		}
		return out, err
	}
	f := b.snapshot().Forge
	if f.Kind != r.GroupKind || f.Base == "" {
		return nil, errors.New("aucune forge " + r.GroupKind + " réglée : choisissez son type, son adresse et son jeton dans « GitLab, Forgejo… »")
	}
	rs, err := f.GroupRepos(ctx, r.Group)
	out := make([]groupRepo, 0, len(rs))
	for _, x := range rs {
		out = append(out, groupRepo{full: x.FullName, url: x.CloneURL, branch: x.Branch})
	}
	return out, err
}

// isTracked : les PR dont on suit les lignes modifiées : celles de Renovate et celles qu'Argonis a ouvertes.
func isTracked(p github.PR) bool {
	return isRenovate(p) || strings.HasPrefix(p.Branch, github.BranchPrefix)
}

func isRenovate(p github.PR) bool {
	return strings.Contains(strings.ToLower(p.Author), "renovate") || strings.HasPrefix(p.Branch, "renovate/")
}

// startPRSync lance une synchronisation sans bloquer la boucle.
func (b *Bumper) startPRSync(ctx context.Context) {
	go func() {
		if err := b.SyncPRs(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("PR de Renovate", "erreur", err)
		}
	}()
}

// SyncPRs lit, pour chaque dépôt GitHub, les PR de Renovate (ouvertes ou fusionnées depuis
// 48 h) et les lignes de version qu'elles modifient. Un seul cycle à la fois. Un dépôt en
// échec garde son ancien état ; le message dit pourquoi, sans le jeton.
func (b *Bumper) SyncPRs(ctx context.Context) error {
	if !b.prBusy.CompareAndSwap(false, true) {
		return nil
	}
	defer b.prBusy.Store(false)
	repos, warns := b.repos(ctx)
	var keep []string
	for _, r := range repos {
		keep = append(keep, r.Name)
	}
	// Un groupe illisible (GitHub coupé, jeton refusé) ne doit rien effacer : on garde l'ancien état.
	if b.snapshot().Repos != nil && len(warns) == 0 {
		b.purge(ctx, keep)
	}
	gh := b.gh()
	errs := warns
	for _, r := range repos {
		m := githubSlug.FindStringSubmatch(r.URL)
		if m == nil {
			continue // dépôt local ou hébergeur autre que GitHub
		}
		if err := b.syncRepoPRs(ctx, gh, r.Name, m[1], m[2]); err != nil {
			errs = append(errs, fmt.Sprintf("%s : %v", r.Name, err))
			var ae *github.APIError
			if errors.As(err, &ae) && ae.RateLimited {
				break
			}
		}
	}
	msg := strings.Join(errs, " ; ")
	_ = b.Store.SetMeta(ctx, store.MetaPRMessage, msg)
	if ctx.Err() == nil {
		_ = b.Store.SetMeta(ctx, store.MetaPRSyncedAt, time.Now().UTC().Format(time.RFC3339))
	}
	if msg != "" {
		return errors.New(msg)
	}
	return nil
}

// prChanges lit les lignes de version modifiées par une PR.
func prChanges(ctx context.Context, gh *github.Client, owner, name string, number int) ([]store.PRChange, error) {
	files, err := gh.PRFiles(ctx, owner, name, number)
	if err != nil {
		return nil, err
	}
	var out []store.PRChange
	for _, f := range files {
		for _, c := range bump.ParsePatch(f.File, f.Patch) {
			out = append(out, store.PRChange{File: c.File, Old: c.Old, New: c.New, Context: c.Context})
		}
	}
	return out, nil
}

func (b *Bumper) syncRepoPRs(ctx context.Context, gh *github.Client, scope, owner, name string) error {
	prs, err := gh.PRs(ctx, owner, name)
	if err != nil {
		return err
	}
	old, err := b.Store.RepoPRs(ctx)
	if err != nil {
		return err
	}
	prev := map[int]store.RepoPR{}
	for _, p := range old {
		if p.Scope == scope {
			prev[p.Number] = p
		}
	}
	var out []store.RepoPR
	for _, p := range prs {
		if !isTracked(p) {
			continue
		}
		rp := store.RepoPR{
			Scope: scope, Number: p.Number, Title: p.Title, URL: p.URL, Branch: p.Branch, Draft: p.Draft,
			Merged: p.Merged, Conflict: p.Conflict, CI: p.CI, UpdatedAt: p.UpdatedAt, MergedAt: p.MergedAt,
		}
		if o, ok := prev[p.Number]; ok && o.UpdatedAt.Equal(p.UpdatedAt) && o.Merged == p.Merged {
			rp.Changes = o.Changes // inchangée : on ne relit pas ses fichiers
		} else if rp.Changes, err = prChanges(ctx, gh, owner, name, p.Number); err != nil {
			return err
		}
		out = append(out, rp)
	}
	return b.Store.ReplaceRepoPRs(ctx, scope, out)
}
