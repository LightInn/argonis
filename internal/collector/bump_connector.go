package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/github"

	"github.com/LightInn/argonis/internal/store"
)

// testTick exécute le test du connecteur quand le dashboard ou l'API le demande. Le test passe
// par le réseau : il tourne à part, sans retarder la boucle (et la demande est consommée d'abord).
func (b *Bumper) testTick(ctx context.Context) {
	if !b.ready(ctx, store.MetaConnTest) {
		return
	}
	req, err := b.Store.TakeMeta(ctx, store.MetaConnTest)
	if err != nil || req == "" {
		return
	}
	res := b.TestConnector(ctx)
	if raw, err := json.Marshal(res); err == nil {
		_ = b.Store.SetMeta(ctx, store.MetaConnTestRes, string(raw))
	}
}

// TestConnector vérifie chaque dépôt (lisible avec ce jeton), compte les PR de Renovate vues
// et dit pourquoi un dépôt échoue. Les messages viennent du client GitHub : sans le jeton.
func (b *Bumper) TestConnector(ctx context.Context) store.ConnectorTest {
	res := store.ConnectorTest{At: time.Now().UTC(), Repos: []store.ConnectorRepo{}}
	repos, warns := b.repos(ctx)
	if len(repos) == 0 && len(warns) == 0 {
		res.Message = "aucun dépôt configuré : ajoutez-en dans les réglages (« Dépôts d'infrastructure »)"
		return res
	}
	gh := b.gh()
	forgeCfg := b.snapshot().Forge
	ok := len(warns) == 0
	for _, r := range repos {
		cr, prs := checkRepo(ctx, gh, &forgeCfg, r)
		res.PRs += prs
		ok = ok && cr.OK
		res.Repos = append(res.Repos, cr)
	}
	res.OK = ok
	switch {
	case len(warns) > 0:
		res.Message = strings.Join(warns, " ; ")
	case ok:
		// Le nombre de PR de Renovate est à part (PRs) : le dashboard l'ajoute s'il y en a.
		res.Message = fmt.Sprintf("%d dépôts lisibles", len(repos))
		if len(repos) == 1 {
			res.Message = "1 dépôt lisible"
		}
	default:
		res.Message = "au moins un dépôt n'est pas lisible"
	}
	if c := b.snapshot(); c.Token == "" && c.Forge.Token == "" {
		res.Message += " (aucun jeton : dépôts publics seulement)"
	}
	return res
}

// checkRepo vérifie un dépôt : dossier local lisible, ou dépôt GitHub et ses PR de Renovate
// (prs, leur nombre).
func checkRepo(ctx context.Context, gh *github.Client, f *forge.Client, r BumpRepo) (cr store.ConnectorRepo, prs int) {
	cr = store.ConnectorRepo{Name: r.Name}
	m := githubSlug.FindStringSubmatch(r.URL)
	switch {
	case r.Path != "":
		if st, err := os.Stat(r.Path); err != nil || !st.IsDir() {
			cr.Message = "dossier introuvable : " + r.Path
		} else {
			cr.OK, cr.Message = true, "dossier local lisible"
		}
		return cr, 0
	case m == nil && f.Kind != "" && f.Token != "" && strings.HasPrefix(r.URL, strings.TrimRight(f.Base, "/")+"/"):
		path := strings.TrimPrefix(r.URL, strings.TrimRight(f.Base, "/")+"/")
		if fr, err := f.Check(ctx, path); err != nil {
			cr.Message = err.Error()
		} else {
			cr.OK, cr.Message = true, fmt.Sprintf("%s lisible sur %s (branche %s), sans suivi des PR", fr.FullName, f.Name(), fr.Branch)
		}
		return cr, 0
	case m == nil:
		cr.OK, cr.Message = true, "dépôt hors GitHub : cloné, sans suivi des PR"
		return cr, 0
	}
	acc, err := gh.Access(ctx, m[1], m[2])
	if err != nil {
		cr.Message = err.Error()
		return cr, 0
	}
	if len(acc.Missing) > 0 {
		cr.Missing = acc.Missing
		cr.Message = github.MissingMessage(acc.FullName, acc.Missing)
		return cr, 0
	}
	msg := fmt.Sprintf("%s lisible (branche %s)", acc.FullName, acc.Branch)
	all, err := gh.PRs(ctx, m[1], m[2])
	if err != nil {
		cr.Message = "dépôt lisible mais PR illisibles : " + err.Error()
		return cr, 0
	}
	for _, p := range all {
		if isRenovate(p) {
			prs++
		}
	}
	cr.OK, cr.Message = true, msg+fmt.Sprintf(", %d PR de Renovate", prs)
	return cr, prs
}

func (b *Bumper) githubCatalog(ctx context.Context) ([]store.CatalogRepo, error) {
	rs, err := b.gh().Repos(ctx)
	out := make([]store.CatalogRepo, 0, len(rs))
	for _, r := range rs {
		out = append(out, store.CatalogRepo{FullName: r.FullName, Branch: r.Branch, Private: r.Private})
	}
	return out, err
}

func forgeCatalog(ctx context.Context, f *forge.Client) ([]store.CatalogRepo, error) {
	rs, err := f.Repos(ctx)
	out := make([]store.CatalogRepo, 0, len(rs))
	for _, r := range rs {
		out = append(out, store.CatalogRepo{FullName: r.FullName, Branch: r.Branch, Private: r.Private, URL: r.CloneURL, Forge: f.Name()})
	}
	return out, err
}

// requestWait : au-delà, une demande se traite même si les réglages enregistrés avant elle
// n'ont pas encore été relus (une analyse en cours retarde la relecture, une erreur peut
// l'empêcher) : mieux vaut un résultat sur l'ancienne configuration qu'une attente sans fin.
const requestWait = 30 * time.Second

// ready dit si une demande du dashboard peut être traitée. Elle attend seulement quand des
// réglages ont été enregistrés après la dernière configuration reçue (un dépôt ajouté, un jeton
// collé), et au plus requestWait. Une demande sans date lisible se traite tout de suite.
func (b *Bumper) ready(ctx context.Context, key string) bool {
	req, err := b.Store.Meta(ctx, key)
	if err != nil || req == "" {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, req)
	if err != nil || time.Since(at) >= requestWait {
		return true
	}
	raw, _ := b.Store.Meta(ctx, store.MetaSettingsAt)
	saved, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return true // aucun réglage enregistré : rien à attendre
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.appliedAt.Before(saved)
}

// tokenChanged : un nouveau jeton en lecture appelle une nouvelle liste de ses dépôts ; sans
// jeton, la liste est vidée.
// La demande porte la date de cette configuration : elle est prête aussitôt.
func (b *Bumper) tokenChanged(ctx context.Context, token string, at time.Time) { // token : tous les jetons en lecture, mis bout à bout
	if token == "" {
		_ = b.Store.SetRepoCatalog(ctx, store.RepoCatalog{At: time.Now().UTC(), Repos: []store.CatalogRepo{}})
		return
	}
	_ = b.Store.SetMeta(ctx, store.MetaRepoCatalogReq, at.UTC().Format(time.RFC3339Nano))
}

// catalogTick publie, à la demande du dashboard ou après un changement de jeton, la liste des
// dépôts que le jeton en lecture peut lire.
func (b *Bumper) catalogTick(ctx context.Context) {
	if !b.ready(ctx, store.MetaRepoCatalogReq) {
		return
	}
	if req, err := b.Store.TakeMeta(ctx, store.MetaRepoCatalogReq); err != nil || req == "" {
		return
	}
	_ = b.Store.SetRepoCatalog(ctx, b.Catalog(ctx))
}

// Catalog liste les dépôts que les jetons en lecture (GitHub, autre forge) peuvent lire. Les
// messages viennent des clients : sans le jeton.
func (b *Bumper) Catalog(ctx context.Context) store.RepoCatalog {
	res := store.RepoCatalog{At: time.Now().UTC(), Repos: []store.CatalogRepo{}}
	c := b.snapshot()
	f := c.Forge
	hasForge := f.Kind != "" && f.Base != "" && f.Token != ""
	if c.Token == "" && !hasForge {
		res.Message = "aucun jeton en lecture : collez-en un pour voir vos dépôts"
		return res
	}
	var msgs []string
	if c.Token != "" {
		rs, err := b.githubCatalog(ctx)
		res.Repos = append(res.Repos, rs...)
		if err != nil {
			msgs = append(msgs, "GitHub : "+err.Error())
		}
	}
	if hasForge {
		rs, err := forgeCatalog(ctx, &f)
		res.Repos = append(res.Repos, rs...)
		if err != nil {
			msgs = append(msgs, f.Name()+" : "+err.Error())
		}
	}
	res.Message = strings.Join(msgs, " ; ")
	return res
}
