package collector

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// fakeDeployer : un Coolify qui accepte le déploiement, puis rend les états de statuses un à un.
type fakeDeployer struct {
	err      error
	uuid     string
	statuses []string
	deploys  []string
	rebuilds []bool
}

func (f *fakeDeployer) Deploy(_ context.Context, uuid string, rebuild bool) (coolify.Deployment, error) {
	f.deploys = append(f.deploys, uuid)
	f.rebuilds = append(f.rebuilds, rebuild)
	if f.err != nil {
		return coolify.Deployment{}, f.err
	}
	return coolify.Deployment{UUID: f.uuid, Message: "Application blog deployment queued."}, nil
}

func (f *fakeDeployer) DeploymentStatus(context.Context, string) (string, error) {
	if len(f.statuses) == 0 {
		return "", coolify.ErrNoStatus
	}
	s := f.statuses[0]
	if len(f.statuses) > 1 {
		f.statuses = f.statuses[1:]
	}
	return s, nil
}

func requestRedeploy(t *testing.T) (*store.Store, *Redeployer) {
	t.Helper()
	st, a := storetest.CoolifyApp(t)
	if _, err := st.RequestRedeploy(t.Context(), a.ID, "app123", "passkey « portable »"); err != nil {
		t.Fatal(err)
	}
	return st, &Redeployer{Store: st}
}

func lastRedeploy(t *testing.T, st *store.Store) store.Redeploy {
	t.Helper()
	d, ok, err := st.LastRedeploy(t.Context(), "app123")
	if err != nil || !ok {
		t.Fatalf("aucune demande : %v", err)
	}
	return d
}

// La demande déposée par le web part chez Coolify, est suivie jusqu'à la fin, puis une
// nouvelle analyse est demandée.
func TestRedeployerFollowsDeployment(t *testing.T) {
	ctx := t.Context()
	st, rd := requestRedeploy(t)
	api := &fakeDeployer{uuid: "dep1", statuses: []string{"in_progress", "finished"}}
	rd.Apply(api, "")

	if !rd.Tick(ctx, false) {
		t.Fatal("le déploiement accepté doit être suivi")
	}
	if d := lastRedeploy(t, st); d.State != store.RedeployRunning || d.Deployment != "dep1" || !strings.Contains(d.Message, "queued") {
		t.Fatalf("après la demande : %+v", d)
	}
	if !rd.Tick(ctx, true) || lastRedeploy(t, st).State != store.RedeployRunning {
		t.Fatal("en cours chez Coolify : toujours suivi")
	}
	if rd.Tick(ctx, true) {
		t.Error("fini : plus rien à suivre")
	}
	d := lastRedeploy(t, st)
	if d.State != store.RedeployOK || d.DoneAt.IsZero() || !strings.Contains(d.Message, "Redéployé") {
		t.Errorf("fin : %+v", d)
	}
	if kind, _ := st.TakeScanRequests(ctx); kind != KindFull {
		t.Errorf("nouvelle analyse : %q", kind)
	}
	if len(api.deploys) != 1 {
		t.Errorf("un seul appel à Coolify : %v", api.deploys)
	}
	if rd.Tick(ctx, false) {
		t.Error("sans signal ni suivi, rien n'est lu")
	}
}

// Coolify refuse, le redéploiement est désactivé, Coolify ne dit jamais la fin, ou ne donne
// pas d'avancement : chaque cas finit avec un message qui dit quoi faire.
func TestRedeployerEndings(t *testing.T) {
	ctx := context.Background()

	st, rd := requestRedeploy(t)
	rd.Apply(&fakeDeployer{err: &coolify.HTTPError{Status: 403, Message: "coolify refuse : le jeton n'a pas la permission « deploy »"}}, "")
	rd.Tick(ctx, false)
	if d := lastRedeploy(t, st); d.State != store.RedeployError || d.Message != "Coolify refuse : le jeton n'a pas la permission « deploy »." {
		t.Errorf("refus : %+v", d)
	}

	// Sans réponse de Coolify, la demande lui est peut-être parvenue : issue inconnue.
	st, rd = requestRedeploy(t)
	rd.Apply(&fakeDeployer{err: errors.New("coolify injoignable : context deadline exceeded")}, "")
	rd.Tick(ctx, false)
	if d := lastRedeploy(t, st); d.State != store.RedeployError || !strings.HasPrefix(d.Message, "Issue inconnue") {
		t.Errorf("sans réponse : %+v", d)
	}

	st, rd = requestRedeploy(t)
	rd.Apply(nil, "le redéploiement est désactivé")
	rd.Tick(ctx, false)
	if d := lastRedeploy(t, st); d.State != store.RedeployError || !strings.Contains(d.Message, "désactivé") {
		t.Errorf("désactivé : %+v", d)
	}

	st, rd = requestRedeploy(t)
	rd.Apply(&fakeDeployer{uuid: "dep1", statuses: []string{"in_progress"}}, "")
	rd.Tick(ctx, false)
	rd.Now = func() time.Time { return time.Now().Add(redeployTimeout + time.Minute) }
	if rd.Tick(ctx, true) {
		t.Error("passé le délai, plus de suivi")
	}
	if d := lastRedeploy(t, st); d.State != store.RedeployError || !strings.Contains(d.Message, "30 minutes") {
		t.Errorf("délai : %+v", d)
	}

	st, rd = requestRedeploy(t)
	rd.Apply(&fakeDeployer{uuid: "dep1"}, "")
	rd.Tick(ctx, false)
	rd.Tick(ctx, true)
	if d := lastRedeploy(t, st); d.State != store.RedeployOK || !strings.Contains(d.Message, "sans en donner l'avancement") {
		t.Errorf("sans avancement : %+v", d)
	}

	// Un collecteur arrêté plus de 10 minutes ne redéploie pas en redémarrant.
	st, rd = requestRedeploy(t)
	late := &fakeDeployer{uuid: "dep1"}
	rd.Apply(late, "")
	rd.Now = func() time.Time { return time.Now().Add(store.RedeployExpire + time.Minute) }
	rd.Tick(ctx, true)
	if d := lastRedeploy(t, st); d.State != store.RedeployError || d.Message != store.RedeployExpired || len(late.deploys) != 0 {
		t.Errorf("demande expirée : %+v, appels %v", d, late.deploys)
	}

	st, rd = requestRedeploy(t)
	rd.Apply(&fakeDeployer{}, "")
	rd.Tick(ctx, false)
	if d := lastRedeploy(t, st); d.State != store.RedeployOK || !strings.Contains(d.Message, "a pris la demande") {
		t.Errorf("sans déploiement à suivre : %+v", d)
	}
}

// Le collecteur ne se fie pas à la ligne : une demande écrite en base hors du dashboard ne
// redéploie que ce qu'un geste du plan demande, avec la reconstruction tirée du geste.
func TestRedeployerChecksPlan(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "a.db")
	st, a := storetest.CoolifyAppAt(t, path)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	forge := func(action, uuid string, rebuild bool) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO redeploys(at, action_id, uuid, rebuild, state) VALUES (?, ?, ?, ?, 'pending')`,
			time.Now().UTC().Format(time.RFC3339), action, uuid, rebuild); err != nil {
			t.Fatal(err)
		}
	}
	api := &fakeDeployer{uuid: "dep1", statuses: []string{"finished"}}
	rd := &Redeployer{Store: st}
	rd.Apply(api, "")

	forge(a.ID, "autre-ressource", true)
	forge("image|inconnu", "app123", true)
	rd.Tick(ctx, true)
	if len(api.deploys) != 0 {
		t.Fatalf("demandes hors du plan envoyées à Coolify : %v", api.deploys)
	}
	if log, _ := st.Redeploys(ctx, 10); len(log) != 2 || log[0].State != store.RedeployError || !strings.HasPrefix(log[0].Message, "Refusé") {
		t.Errorf("journal : %+v", log)
	}

	// Ressource du geste, mais reconstruction forgée : le genre du geste décide.
	forge(a.ID, "app123", a.Kind != store.ActRebuild)
	rd.Tick(ctx, true)
	if len(api.rebuilds) != 1 || api.rebuilds[0] != (a.Kind == store.ActRebuild) {
		t.Errorf("reconstruction : %v pour un geste %s", api.rebuilds, a.Kind)
	}
	if d := lastRedeploy(t, st); d.Name != "blog" {
		t.Errorf("nom tiré du plan : %+v", d)
	}
}

// Un collecteur arrêté entre l'écriture de « starting » et la réponse de Coolify : au
// redémarrage, issue inconnue, sans second appel.
func TestRedeployerNoSecondCallAfterCrash(t *testing.T) {
	ctx := t.Context()
	st, rd := requestRedeploy(t)
	d := lastRedeploy(t, st)
	d.State = store.RedeployStarting
	if err := st.SetRedeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	api := &fakeDeployer{uuid: "dep1"}
	rd.Apply(api, "")
	rd.Tick(ctx, true)
	if d := lastRedeploy(t, st); d.State != store.RedeployError || !strings.HasPrefix(d.Message, "Issue inconnue") || len(api.deploys) != 0 {
		t.Errorf("reprise : %+v, appels %v", d, api.deploys)
	}
}
