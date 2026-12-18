package store

import (
	"context"
	"errors"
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
	must(t, st.TouchNode(ctx, "xenos", RolePrimary, "v1", time.Hour, ""))

	for _, c := range []struct{ node, kind string }{{"vps2", "rm -rf /"}, {"xenos", TaskScan}, {"inconnue", TaskScan}} {
		if _, err := st.RequestNodeTask(ctx, c.node, c.kind); !errors.Is(err, ErrUnknownTask) {
			t.Errorf("%s/%s accepté : %v", c.node, c.kind, err)
		}
	}
	id, err := st.RequestNodeTask(ctx, "vps2", TaskScan)
	must(t, err)
	if again, _ := st.RequestNodeTask(ctx, "vps2", TaskScan); again != id {
		t.Fatal("une tâche identique en attente ne doit pas être dupliquée")
	}
	if _, ok, _ := st.TakeNodeTask(ctx, "vps3"); ok {
		t.Fatal("vps3 a reçu la tâche de vps2")
	}
	task, ok, err := st.TakeNodeTask(ctx, "vps2")
	must(t, err)
	if !ok || task.ID != id || task.Kind != TaskScan {
		t.Fatalf("tâche remise : %+v %v", task, ok)
	}
	if _, ok, _ := st.TakeNodeTask(ctx, "vps2"); ok {
		t.Fatal("tâche remise deux fois")
	}
	if err := st.FinishNodeTask(ctx, "vps3", id, true, "fait"); err == nil {
		t.Fatal("une autre machine a conclu la tâche")
	}
	must(t, st.FinishNodeTask(ctx, "vps2", id, true, "inventaire envoyé"))

	nodes, err := st.Nodes(ctx)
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
	if _, ok, _ := st.TakeNodeTask(ctx, "vps2"); ok {
		t.Fatal("tâche périmée remise")
	}
	nodes, _ := st.Nodes(ctx)
	if nodes[0].Task == nil || nodes[0].Task.Status != TaskExpired {
		t.Fatalf("tâche : %+v", nodes[0].Task)
	}
}
