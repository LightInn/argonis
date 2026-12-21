package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// recheckFixture : une image construite par vous (dépôt moi/app) sur le principal vps1 et sur
// le secondaire sec1, avec openssl 3.0.1 vulnérable : un geste « reconstruire » sur chacun.
// vps1 porte aussi une base, hors du geste.
func recheckFixture(t *testing.T) (st *Store, local, remote Action) {
	t.Helper()
	ctx := context.Background()
	st = openTest(t)
	must(t, st.TouchNode(ctx, "vps1", RolePrimary, "test", time.Hour, ""))
	joinedNode(t, st, "sec1")
	vulnerable := []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1", Location: "var/lib/dpkg/status"}}
	must(t, st.ReplacePackages(ctx, "image:vps1:a", vulnerable, ""))
	must(t, st.ReplacePackages(ctx, "image:sec1:a", vulnerable, ""))
	must(t, st.ReplacePackages(ctx, "image:vps1:db", nil, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:app", Kind: KindContainer, Name: "app", Image: "app:1", Source: "image:vps1:a", CoolifyGit: "moi/app", Project: "app", State: "running"},
		{ID: "vps1/container:db", Kind: KindContainer, Name: "db", Image: "postgres:16", Source: "image:vps1:db", State: "running"},
	}, ""))
	must(t, st.SyncTargets(ctx, "sec1", []Target{
		{ID: "sec1/container:app", Kind: KindContainer, Name: "app", Image: "app:1", Source: "image:sec1:a", CoolifyGit: "moi/app", Project: "app", State: "running"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:12", "openssl", "3.0.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		switch a.Targets[0].Node {
		case "vps1":
			local = a
		case "sec1":
			remote = a
		}
	}
	if local.ID == "" || remote.ID == "" {
		t.Fatalf("gestes attendus sur vps1 et sec1 : %+v", plan.Actions)
	}
	return st, local, remote
}

func recheckOf(t *testing.T, st *Store, actionID string) Recheck {
	t.Helper()
	m, err := st.Rechecks(context.Background(), WholeFleet)
	must(t, err)
	r, ok := m[actionID]
	if !ok {
		t.Fatalf("aucune revérification pour %s : %+v", actionID, m)
	}
	return r
}

// Un geste du principal : une demande d'analyse de sa seule cible, prise à part des analyses
// complètes, close par l'analyse qui l'a prise, et pas avant.
func TestRecheckLocal(t *testing.T) {
	ctx := context.Background()
	st, local, _ := recheckFixture(t)
	r, err := st.RequestRecheck(ctx, local.ID)
	must(t, err)
	if r.Done() || !slices.Equal(r.Vulns, []string{"DEBIAN-1"}) || r.Title != local.Title {
		t.Fatalf("revérification : %+v", r)
	}
	again, err := st.RequestRecheck(ctx, local.ID)
	must(t, err)
	if again.ID != r.ID {
		t.Fatalf("seconde demande pendant la première : %d, attendu %d (pas de doublon)", again.ID, r.ID)
	}
	if _, err := st.RequestRecheck(ctx, "rebuild|ailleurs"); !errors.Is(err, ErrRecheckNotFound) {
		t.Fatalf("geste inconnu : %v", err)
	}

	// Une analyse finie avant que le collecteur ne prenne la demande ne la close pas.
	must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{}))
	if recheckOf(t, st, local.ID).Done() {
		t.Fatal("close sans que ses cibles aient été relues")
	}
	if kind, err := st.TakeScanRequests(ctx); err != nil || kind != "" {
		t.Fatalf("TakeScanRequests : %q, %v ; une revérification n'est pas une analyse complète", kind, err)
	}
	ids, err := st.TakeTargetScans(ctx)
	must(t, err)
	if !slices.Equal(ids, []string{"vps1/container:app"}) {
		t.Fatalf("cibles à relire : %v, attendu la seule cible du geste", ids)
	}
	if ids, _ := st.TakeTargetScans(ctx); len(ids) != 0 {
		t.Fatalf("demandes prises deux fois : %v", ids)
	}
	must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{}))
	r = recheckOf(t, st, local.ID)
	if !r.Done() || len(r.Unread) != 0 || len(r.Read()) != 1 || r.Read()[0].ID != "vps1/container:app" {
		t.Fatalf("après l'analyse : %+v", r)
	}

	// Rien n'a changé : le geste corrige encore la faille. Corrigée, le geste disparaît.
	if n := r.Remaining(&local); n != 1 {
		t.Fatalf("encore là : %d, attendu 1", n)
	}
	if n := r.Remaining(nil); n != 0 {
		t.Fatalf("geste disparu : %d, attendu 0", n)
	}
}

// Une analyse en échec close les revérifications qu'elle avait prises : aucune cible relue.
func TestRecheckRunError(t *testing.T) {
	ctx := context.Background()
	st, local, _ := recheckFixture(t)
	_, err := st.RequestRecheck(ctx, local.ID)
	must(t, err)
	_, err = st.TakeTargetScans(ctx)
	must(t, err)
	must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{Err: errors.New("Docker injoignable")}))
	r := recheckOf(t, st, local.ID)
	if !r.Done() || len(r.Read()) != 0 || !slices.Equal(r.UnreadReasons(), []string{"analyse en échec : Docker injoignable"}) {
		t.Fatalf("revérification : %+v", r)
	}
}

// Une cible que le collecteur n'a pas pu relire (machine introuvable, image illisible) est
// notée avec sa raison ; un rapprochement incomplet ne permet de conclure sur aucune.
func TestRecheckUnread(t *testing.T) {
	ctx := context.Background()
	st, local, _ := recheckFixture(t)
	_, err := st.RequestRecheck(ctx, local.ID)
	must(t, err)
	// Avant la prise, rien n'est noté : ce n'est pas l'analyse de cette revérification.
	must(t, st.RecheckUnread(ctx, map[string]string{"vps1/container:app": "trop tôt"}))
	_, err = st.TakeTargetScans(ctx)
	must(t, err)
	must(t, st.RecheckUnread(ctx, map[string]string{"vps1/container:app": "vps1 : machine introuvable", "autre": "x"}))
	must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{}))
	r := recheckOf(t, st, local.ID)
	if !r.Done() || len(r.Read()) != 0 || !slices.Equal(r.UnreadReasons(), []string{"vps1 : machine introuvable"}) {
		t.Fatalf("revérification : %+v", r)
	}

	// Une nouvelle demande, relue par un rapprochement partiel : rien n'est conclu non plus.
	_, err = st.RequestRecheck(ctx, local.ID)
	must(t, err)
	_, err = st.TakeTargetScans(ctx)
	must(t, err)
	must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{Incomplete: "3 fiches OSV non récupérées"}))
	r = recheckOf(t, st, local.ID)
	if !r.Done() || len(r.Read()) != 0 || !strings.HasPrefix(r.UnreadReasons()[0], "rapprochement incomplet : 3 fiches") {
		t.Fatalf("revérification : %+v", r)
	}
}

// Une revérification d'avant le suivi par cible garde son message comme raison : sans savoir
// quelles cibles il concerne, aucune n'est tenue pour relue.
func TestRecheckLegacyMessage(t *testing.T) {
	ctx := context.Background()
	st, local, _ := recheckFixture(t)
	_, err := st.db.ExecContext(ctx, `INSERT INTO rechecks(action_id, title, vulns, requested_at, done_at, message) VALUES (?, 't', 'DEBIAN-1', ?, ?, 'sec1 non relu : disque plein')`,
		local.ID, now(), now())
	must(t, err)
	r := recheckOf(t, st, local.ID)
	if len(r.Read()) != 0 || !slices.Equal(r.UnreadReasons(), []string{"sec1 non relu : disque plein"}) {
		t.Fatalf("revérification : %+v", r)
	}
}

// Un geste d'un secondaire : une tâche « scan », aucune demande au collecteur ; close par la
// première analyse partie après la fin de la tâche (son rapprochement a l'inventaire reçu).
func TestRecheckSecondary(t *testing.T) {
	ctx := context.Background()
	st, _, remote := recheckFixture(t)
	_, err := st.RequestRecheck(ctx, remote.ID)
	must(t, err)
	if ids, _ := st.TakeTargetScans(ctx); len(ids) != 0 {
		t.Fatalf("cibles d'un secondaire demandées au collecteur : %v", ids)
	}
	must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{}))
	if recheckOf(t, st, remote.ID).Done() {
		t.Fatal("close avant que le secondaire n'ait relu sa machine")
	}
	task, ok, err := st.TakeNodeTask(ctx, "sec1", "test")
	must(t, err)
	if !ok || task.Kind != TaskScan {
		t.Fatalf("tâche du secondaire : %+v, %v", task, ok)
	}
	must(t, st.FinishNodeTask(ctx, "sec1", task.ID, true, "inventaire envoyé"))
	// Une analyse partie avant la fin de la tâche (même seconde) n'a peut-être pas l'inventaire.
	must(t, st.FinishRechecks(ctx, time.Now().Add(-time.Second), RecheckEnd{}))
	if recheckOf(t, st, remote.ID).Done() {
		t.Fatal("close par une analyse partie avant la fin de la tâche")
	}
	must(t, st.FinishRechecks(ctx, time.Now().Add(2*time.Second), RecheckEnd{}))
	if r := recheckOf(t, st, remote.ID); !r.Done() || len(r.Unread) != 0 || len(r.Read()) != 1 {
		t.Fatalf("après l'analyse suivante : %+v", r)
	}
}

// Un secondaire en échec : la revérification se close, ses cibles non relues, et dit pourquoi.
func TestRecheckSecondaryFailed(t *testing.T) {
	ctx := context.Background()
	st, _, remote := recheckFixture(t)
	_, err := st.RequestRecheck(ctx, remote.ID)
	must(t, err)
	task, _, err := st.TakeNodeTask(ctx, "sec1", "test")
	must(t, err)
	must(t, st.FinishNodeTask(ctx, "sec1", task.ID, false, "disque plein"))
	must(t, st.FinishRechecks(ctx, time.Now().Add(2*time.Second), RecheckEnd{}))
	if r := recheckOf(t, st, remote.ID); !r.Done() || len(r.Read()) != 0 || !slices.Equal(r.UnreadReasons(), []string{"sec1 : disque plein"}) {
		t.Fatalf("revérification : %+v", r)
	}
}

// Un secondaire muet : sa tâche expire, ses cibles ne sont pas relues (« sec1 n'a pas répondu »).
func TestRecheckSecondarySilent(t *testing.T) {
	ctx := context.Background()
	st, _, remote := recheckFixture(t)
	_, err := st.RequestRecheck(ctx, remote.ID)
	must(t, err)
	old := time.Now().UTC().Add(-TaskTTL - time.Minute).Format(time.RFC3339)
	_, err = st.db.ExecContext(ctx, `UPDATE node_tasks SET requested_at=? WHERE node='sec1'`, old)
	must(t, err)
	must(t, st.FinishRechecks(ctx, time.Now().Add(2*time.Second), RecheckEnd{}))
	if r := recheckOf(t, st, remote.ID); !r.Done() || len(r.Read()) != 0 || !slices.Equal(r.UnreadReasons(), []string{"sec1 n'a pas répondu"}) {
		t.Fatalf("revérification : %+v", r)
	}
}

// SyncSomeTargets n'écrit que les cibles relues : les autres de la machine restent présentes.
func TestSyncSomeTargets(t *testing.T) {
	ctx := context.Background()
	st, _, _ := recheckFixture(t)
	must(t, st.ReplacePackages(ctx, "image:vps1:a2", nil, ""))
	must(t, st.SyncSomeTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:app", Kind: KindContainer, Name: "app", Image: "app:2", Source: "image:vps1:a2", CoolifyGit: "moi/app", Project: "app", State: "running"},
	}, []string{"vps1/container:app"}))
	known, err := st.syncedTargets(ctx, "vps1")
	must(t, err)
	if !known["vps1/container:db"].present || !known["vps1/container:app"].present {
		t.Fatalf("cibles de vps1 : %+v", known)
	}
	// Une cible relue et introuvable (conteneur supprimé) devient absente, elle seule.
	must(t, st.SyncSomeTargets(ctx, "vps1", nil, []string{"vps1/container:app"}))
	known, err = st.syncedTargets(ctx, "vps1")
	must(t, err)
	if known["vps1/container:app"].present || !known["vps1/container:db"].present {
		t.Fatalf("cibles de vps1 : %+v", known)
	}
}

// Une revérification demandée avant le suivi par cible, prise par le collecteur : un échec
// (ici une cible non relue par l'analyse, ou un rapprochement partiel) l'empêche de conclure.
func TestRecheckLegacyPending(t *testing.T) {
	ctx := context.Background()
	for name, end := range map[string]func(st *Store){
		"cible non relue": func(st *Store) {
			must(t, st.RecheckUnread(ctx, map[string]string{"vps1/container:app": "vps1 : machine introuvable"}))
			must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{}))
		},
		"rapprochement partiel": func(st *Store) {
			must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{Incomplete: "fiches manquantes"}))
		},
		"analyse en échec": func(st *Store) {
			must(t, st.FinishRechecks(ctx, time.Now(), RecheckEnd{Err: errors.New("Docker injoignable")}))
		},
	} {
		st, local, _ := recheckFixture(t)
		_, err := st.db.ExecContext(ctx, `INSERT INTO rechecks(action_id, title, vulns, requested_at, local) VALUES (?, 't', 'DEBIAN-1', ?, ?)`,
			local.ID, now(), recheckLocalAsked)
		must(t, err)
		_, err = st.db.ExecContext(ctx, `INSERT INTO scan_requests(requested_at, kind) VALUES (?, ?)`, now(), scanTargetPrefix+"vps1/container:app")
		must(t, err)
		_, err = st.TakeTargetScans(ctx)
		must(t, err)
		end(st)
		r := recheckOf(t, st, local.ID)
		if !r.Done() || len(r.UnreadReasons()) != 1 || len(r.Read()) != 0 {
			t.Errorf("%s : %+v", name, r)
		}
	}
}
