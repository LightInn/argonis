package collector

import (
	"context"
	"encoding/json"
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
	if !by["ok"].OK || by["prive"].OK || !strings.Contains(by["prive"].Message, "dépôt introuvable ou jeton sans accès") || !by["local"].OK {
		t.Errorf("%+v", res.Repos)
	}
	if res.PRs != 2 {
		t.Errorf("PR de Renovate vues : %d", res.PRs)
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
