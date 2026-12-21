package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

func TestConnectorTestReportsPerRepo(t *testing.T) {
	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{
		prs: prNode(457, "renovate[bot]", "renovate/x", upd) + "," + prNode(458, "renovate[bot]", "renovate/y", upd), files: map[string]string{"457": tagPatch, "458": tagPatch},
		repoCode: map[string]int{"o/prive": 404},
	}
	b, _ := prBumper(t, f.start(t),
		BumpRepo{Name: "ok", URL: "https://github.com/o/ok.git"},
		BumpRepo{Name: "prive", URL: "https://github.com/o/prive.git"},
		BumpRepo{Name: "local", Path: t.TempDir()})
	res := b.TestConnector(context.Background())
	if res.OK || len(res.Repos) != 3 {
		t.Fatalf("%+v", res)
	}
	by := map[string]store.ConnectorRepo{}
	for _, r := range res.Repos {
		by[r.Name] = r
	}
	if !by["ok"].OK || by["prive"].OK || !strings.Contains(by["prive"].Message, "Repository access") || !by["local"].OK {
		t.Errorf("%+v", res.Repos)
	}
	if res.PRs != 2 {
		t.Errorf("PR de Renovate vues : %d", res.PRs)
	}
}

// Le test réussi se dit au singulier comme au pluriel, sans « (s) ».
func TestConnectorTestMessage(t *testing.T) {
	for n, want := range map[int]string{1: "1 dépôt lisible", 2: "2 dépôts lisibles"} {
		var repos []BumpRepo
		for i := range n {
			repos = append(repos, BumpRepo{Name: fmt.Sprint("local", i), Path: t.TempDir()})
		}
		b, _ := prBumper(t, (&fakeGH{}).start(t), repos...)
		if res := b.TestConnector(context.Background()); !res.OK || !strings.HasPrefix(res.Message, want) || strings.Contains(res.Message, "(s)") {
			t.Errorf("%d dépôts : %q", n, res.Message)
		}
	}
}

func TestConnectorTestResultHasNoToken(t *testing.T) {
	f := &fakeGH{repoCode: map[string]int{"o/ok": 401}}
	b, st := prBumper(t, f.start(t), BumpRepo{Name: "ok", URL: "https://github.com/o/ok.git"})
	_, _ = st.TakeMeta(context.Background(), store.MetaConnTest)
	_ = st.SetMeta(context.Background(), store.MetaConnTest, "x")
	b.testTick(context.Background())
	raw, _ := st.Meta(context.Background(), store.MetaConnTestRes)
	if raw == "" || strings.Contains(raw, "SECRETREAD") {
		t.Fatalf("résultat : %q", raw)
	}
	var res store.ConnectorTest
	if err := json.Unmarshal([]byte(raw), &res); err != nil || res.OK || !strings.Contains(res.Repos[0].Message, "jeton refusé") {
		t.Fatalf("%+v %v", res, err)
	}
	if req, _ := st.Meta(context.Background(), store.MetaConnTest); req != "" {
		t.Error("la demande doit être consommée")
	}
}

func TestConnectorTestWithoutRepo(t *testing.T) {
	b, _ := prBumper(t, (&fakeGH{}).start(t))
	res := b.TestConnector(context.Background())
	if res.OK || !strings.Contains(res.Message, "aucun dépôt") {
		t.Fatalf("%+v", res)
	}
}

// Ajouter un dépôt doit lancer son scan tout de suite : sans cela les fichiers (et donc la PR de
// chaque action) n'apparaissaient qu'au prochain passage, jusqu'à 24 h plus tard.
func TestApplyRequestsAScanWhenTheRepoListChanges(t *testing.T) {
	ctx := context.Background()
	b, st := prBumper(t, (&fakeGH{}).start(t), infraRepo)
	took := func() bool { v, _ := st.TakeMeta(ctx, store.MetaBumpRequest); return v != "" }
	if !took() {
		t.Fatal("un premier dépôt connecté doit demander un scan")
	}
	cfg := b.snapshot()
	b.Apply(context.Background(), cfg) // même liste (redémarrage du collecteur, rechargement des réglages)
	if took() {
		t.Error("une liste inchangée ne doit pas relancer de scan")
	}
	cfg.Repos = append(cfg.Repos, BumpRepo{Name: "calebasse", URL: "https://github.com/o/calebasse.git", Branch: "main"})
	b.Apply(context.Background(), cfg)
	if !took() {
		t.Error("un dépôt ajouté doit demander un scan")
	}
	cfg.Repos = nil
	b.Apply(context.Background(), cfg)
	if took() {
		t.Error("retirer tous les dépôts n'a rien à scanner")
	}
}

func TestConnectorTestNamesMissingRights(t *testing.T) {
	f := &fakeGH{forbid: map[string]bool{"/repos/o/ok/pulls": true}}
	b, _ := prBumper(t, f.start(t), BumpRepo{Name: "ok", URL: "https://github.com/o/ok.git"})
	res := b.TestConnector(context.Background())
	if res.OK || len(res.Repos) != 1 || len(res.Repos[0].Missing) != 1 || !strings.Contains(res.Repos[0].Message, "Pull requests : Read-only") {
		t.Fatalf("%+v", res)
	}
}

func TestCatalogListsTokenRepos(t *testing.T) {
	f := &fakeGH{user: `[{"full_name":"o/infra","default_branch":"prod","private":true},{"full_name":"o/vieux","archived":true}]`}
	b, st := prBumper(t, f.start(t))
	ctx := context.Background()
	// le premier jeton reçu demande la liste
	if c := st.RepoCatalog(ctx); !c.Pending {
		t.Fatal("un nouveau jeton doit demander la liste de ses dépôts")
	}
	b.catalogTick(ctx)
	c := st.RepoCatalog(ctx)
	if c.Pending || c.Message != "" || len(c.Repos) != 1 || c.Repos[0] != (store.CatalogRepo{FullName: "o/infra", Branch: "prod", Private: true}) {
		t.Fatalf("%+v", c)
	}
	raw, _ := st.Meta(ctx, store.MetaRepoCatalog)
	if strings.Contains(raw, "SECRETREAD") {
		t.Fatal("le jeton ne doit pas sortir")
	}
	// sans jeton : liste vide, et rien à demander
	cfg := b.snapshot()
	cfg.Token = ""
	b.Apply(ctx, cfg)
	if c := st.RepoCatalog(ctx); len(c.Repos) != 0 || c.Pending {
		t.Fatalf("%+v", c)
	}
}

func TestRequestWaitsOnlyForUnreadSettings(t *testing.T) {
	b, st := prBumper(t, (&fakeGH{}).start(t), BumpRepo{Name: "ok", URL: "https://github.com/o/ok.git"})
	ctx := context.Background()
	stamp := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339Nano) }
	pending := func() bool { req, _ := st.Meta(ctx, store.MetaConnTest); return req != "" }

	// Pendant une analyse, sans réglage enregistré depuis la dernière relecture : traitée tout de suite.
	_ = st.SetMeta(ctx, store.MetaSettingsAt, stamp(-time.Hour))
	_ = st.SetMeta(ctx, store.MetaConnTest, stamp(0))
	b.testTick(ctx)
	if pending() {
		t.Fatal("rien à relire : la demande doit être traitée")
	}

	// Un dépôt vient d'être ajouté, le collecteur ne l'a pas encore relu : elle attend.
	_ = st.SetMeta(ctx, store.MetaSettingsAt, stamp(time.Second))
	_ = st.SetMeta(ctx, store.MetaConnTest, stamp(2*time.Second))
	b.testTick(ctx)
	if !pending() {
		t.Fatal("la demande doit attendre la relecture des réglages")
	}
	b.mu.Lock()
	b.appliedAt = time.Now().Add(3 * time.Second)
	b.mu.Unlock()
	b.testTick(ctx)
	if pending() {
		t.Fatal("réglages relus : la demande doit être traitée")
	}

	// La relecture n'arrive jamais (erreur de réglages) : traitée au bout de requestWait.
	_ = st.SetMeta(ctx, store.MetaSettingsAt, stamp(time.Hour))
	_ = st.SetMeta(ctx, store.MetaConnTest, stamp(-requestWait))
	b.testTick(ctx)
	if pending() {
		t.Fatal("une demande ne doit jamais rester bloquée")
	}
}

// Un enregistrement fait entre la lecture des réglages et Apply n'a pas été lu : la demande attend.
func TestApplyIsDatedWhenSettingsWereRead(t *testing.T) {
	b, st := prBumper(t, (&fakeGH{}).start(t), BumpRepo{Name: "ok", URL: "https://github.com/o/ok.git"})
	ctx := context.Background()
	read := time.Now()
	saved := read.Add(time.Millisecond) // enregistré juste après la lecture
	_ = st.SetMeta(ctx, store.MetaSettingsAt, saved.UTC().Format(time.RFC3339Nano))
	cfg := b.snapshot()
	cfg.ReadAt = read
	b.Apply(ctx, cfg) // Apply tourne après l'enregistrement
	_ = st.SetMeta(ctx, store.MetaConnTest, saved.Add(time.Millisecond).UTC().Format(time.RFC3339Nano))
	b.testTick(ctx)
	if req, _ := st.Meta(ctx, store.MetaConnTest); req == "" {
		t.Fatal("la configuration a été lue avant l'enregistrement : la demande doit attendre")
	}
}
