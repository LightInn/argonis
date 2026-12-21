package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func joinedNode(t *testing.T, st *Store, name string) {
	t.Helper()
	ctx := context.Background()
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	must(t, err)
	must(t, st.JoinNode(ctx, secret, name, "clé-"+name, "v1"))
}

// Le principal ne peut demander que les tâches de la liste fermée, à un secondaire actif ;
// chaque tâche est remise une seule fois, et seul son secondaire peut la conclure.
func TestNodeTasks(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	joinedNode(t, st, "vps2")
	joinedNode(t, st, "vps3")
	must(t, st.TouchNode(ctx, "srv-a", RolePrimary, "v1", time.Hour, ""))

	for _, c := range []struct{ node, kind string }{{"vps2", "rm -rf /"}, {"srv-a", TaskScan}, {"inconnue", TaskScan}} {
		if _, err := st.RequestNodeTask(ctx, c.node, c.kind); !errors.Is(err, ErrUnknownTask) {
			t.Errorf("%s/%s accepté : %v", c.node, c.kind, err)
		}
	}
	id, err := st.RequestNodeTask(ctx, "vps2", TaskScan)
	must(t, err)
	if again, _ := st.RequestNodeTask(ctx, "vps2", TaskScan); again != id {
		t.Fatal("une tâche identique en attente ne doit pas être dupliquée")
	}
	if _, ok, _ := st.TakeNodeTask(ctx, "vps3", ""); ok {
		t.Fatal("vps3 a reçu la tâche de vps2")
	}
	task, ok, err := st.TakeNodeTask(ctx, "vps2", "")
	must(t, err)
	if !ok || task.ID != id || task.Kind != TaskScan {
		t.Fatalf("tâche remise : %+v %v", task, ok)
	}
	if _, ok, _ := st.TakeNodeTask(ctx, "vps2", ""); ok {
		t.Fatal("tâche remise deux fois")
	}
	if err := st.FinishNodeTask(ctx, "vps3", id, true, "fait"); err == nil {
		t.Fatal("une autre machine a conclu la tâche")
	}
	must(t, st.FinishNodeTask(ctx, "vps2", id, true, "inventaire envoyé"))

	nodes, err := st.Nodes(ctx, WholeFleet)
	must(t, err)
	var vps2 Node
	for _, n := range nodes {
		if n.Name == "vps2" {
			vps2 = n
		}
	}
	if vps2.Task == nil || vps2.Task.Status != TaskOK || vps2.Task.Message != "inventaire envoyé" {
		t.Fatalf("dernière tâche : %+v", vps2.Task)
	}
	if !vps2.Controllable(time.Now()) || vps2.Controllable(time.Now().Add(time.Hour)) {
		t.Fatal("vps2 vient de passer : pilotable maintenant, plus dans une heure")
	}
}

// Une demande que le secondaire n'est pas venu chercher à temps est abandonnée : un
// redémarrage ne doit pas tomber des heures plus tard.
func TestNodeTaskExpires(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	joinedNode(t, st, "vps2")
	id, err := st.RequestNodeTask(ctx, "vps2", TaskRestart)
	must(t, err)
	_, err = st.db.ExecContext(ctx, `UPDATE node_tasks SET requested_at=? WHERE id=?`,
		time.Now().Add(-TaskTTL-time.Minute).UTC().Format(time.RFC3339), id)
	must(t, err)
	if _, ok, _ := st.TakeNodeTask(ctx, "vps2", ""); ok {
		t.Fatal("tâche périmée remise")
	}
	nodes, _ := st.Nodes(ctx, WholeFleet)
	if nodes[0].Task == nil || nodes[0].Task.Status != TaskExpired {
		t.Fatalf("tâche : %+v", nodes[0].Task)
	}
}

// Un secondaire silencieux sans raison signalée : le principal dit ce qu'il en sait.
func TestSilenceHint(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		name string
		n    Node
		want string
	}{
		{"version trop ancienne", Node{Role: RoleSecondary, Version: "v0.9.0"}, "sudo argonis update"},
		{"jamais de contact", Node{Role: RoleSecondary, Version: "v0.10.0"}, "Aucun contact depuis l'enregistrement"},
		{"service vivant, premier inventaire", Node{Role: RoleSecondary, Version: "v0.10.0", LastPoll: now.Add(-time.Minute)}, "premier inventaire est en cours"},
		{"raison signalée", Node{Role: RoleSecondary, Version: "v0.9.0", LastError: "principal injoignable"}, ""},
		{"pas silencieuse", Node{Role: RoleSecondary, Version: "v0.9.0", LastSeen: now}, ""},
		{"principal", Node{Role: RolePrimary}, ""},
	} {
		got := c.n.SilenceHint(now)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s : %q", c.name, got)
		}
	}
}

// Supprimer un secondaire retire sa ligne, ses cibles et sa clé (ses envois sont donc
// refusés) ; le principal, lui, ne se supprime pas.
func TestRemoveNode(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	joinedNode(t, st, "srv-b")
	joinedNode(t, st, "srv-b-annexe")
	must(t, st.TouchNode(ctx, "srv-a", RolePrimary, "v1", time.Hour, ""))
	must(t, st.SyncTargets(ctx, "srv-b", []Target{{ID: "srv-b/host", Kind: KindHost, Name: "srv-b", Source: "host:srv-b"}}, ""))
	_, err := st.RequestNodeTask(ctx, "srv-b", TaskScan)
	must(t, err)

	must(t, st.RemoveNode(ctx, "srv-b"))
	nodes, err := st.Nodes(ctx, WholeFleet)
	must(t, err)
	for _, n := range nodes {
		if n.Name == "srv-b" {
			t.Fatalf("la machine supprimée est encore listée : %+v", n)
		}
	}
	if len(nodes) != 2 {
		t.Fatalf("les autres machines doivent rester : %+v", nodes)
	}
	if _, ok, _ := st.NodeKey(ctx, "srv-b"); ok {
		t.Error("la clé de la machine supprimée est encore acceptée")
	}
	var left int
	must(t, st.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM targets WHERE node='srv-b') + (SELECT COUNT(*) FROM node_tasks WHERE node='srv-b')`).Scan(&left))
	if left != 0 {
		t.Errorf("il reste %d ligne(s) de la machine supprimée", left)
	}
	if err := st.RemoveNode(ctx, "srv-a"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("le principal ne doit pas se supprimer : %v", err)
	}
}

// Un envoi encore en cours pendant la suppression ne fait pas revenir la machine.
func TestTouchNodeDoesNotResurrectASecondary(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	joinedNode(t, st, "srv-b")
	must(t, st.RemoveNode(ctx, "srv-b"))
	// l'envoi en cours écrit ses cibles, puis se signale
	must(t, st.SyncTargets(ctx, "srv-b", []Target{{ID: "srv-b/host", Kind: KindHost, Name: "srv-b", Source: "host:srv-b"}}, ""))
	must(t, st.TouchNode(ctx, "srv-b", RoleSecondary, "v1", time.Hour, ""))
	nodes, err := st.Nodes(ctx, WholeFleet)
	must(t, err)
	if len(nodes) != 0 {
		t.Fatalf("la machine supprimée est revenue : %+v", nodes)
	}
	var left int
	must(t, st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE node='srv-b'`).Scan(&left))
	if left != 0 {
		t.Errorf("%d cible(s) orpheline(s) d'une machine supprimée", left)
	}
}
