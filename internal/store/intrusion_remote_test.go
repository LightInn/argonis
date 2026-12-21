package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Un secondaire plus ancien que le principal n'envoie pas son contrôle d'intrusion : la raison
// le dit et donne la commande ; à version égale, on attend son premier passage.
func TestUncontrolledReason(t *testing.T) {
	old := uncontrolledReason("0.18.0", "0.20.0", "")
	if !strings.Contains(old, "0.18.0") || !strings.Contains(old, "plus ancien") || !strings.Contains(old, "sudo argonis update") {
		t.Fatalf("secondaire ancien : %q", old)
	}
	// Sa mise à jour a échoué : la raison qu'il donne est à côté de « plus ancien ».
	failed := uncontrolledReason("0.18.0", "0.20.0", "mise à jour vers 0.20.0 en échec : api.github.com injoignable")
	if !strings.Contains(failed, "plus ancien") || !strings.Contains(failed, "api.github.com injoignable") || !strings.Contains(failed, "sudo argonis update") {
		t.Fatalf("suivi en échec : %q", failed)
	}
	for _, v := range [][2]string{{"0.20.0", "0.20.0"}, {"", "0.20.0"}, {"0.21.0", "0.20.0"}} {
		if r := uncontrolledReason(v[0], v[1], ""); strings.Contains(r, "plus ancien") || !strings.Contains(r, "premier passage") {
			t.Fatalf("%v : %q", v, r)
		}
	}
}

// Une liste dressée par une version qui ne classait pas encore (raisons vides, rien d'attendu),
// puis validée en partie (un lot) : les éléments restants suivent le classement des passages
// suivants. Avant, ils restaient « à regarder » un par un pour toujours : 178 éléments en 167
// lots « seul: » et aucun attendu sur un vrai serveur.
func TestPendingFollowsNewClassification(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	obs := func(classified bool) []IntrusionObs {
		out := []IntrusionObs{
			{Check: "comptes", Key: "user:debian", Kind: "state", Severity: "haute", Title: "Compte debian", Fingerprint: "1000"},
		}
		for _, n := range []string{"daemon", "bin", "_apt", "www-data"} {
			o := IntrusionObs{Check: "comptes", Key: "user:" + n, Kind: "state", Severity: "haute", Title: "Compte " + n, Fingerprint: "1:" + n}
			g := IntrusionObs{Check: "comptes", Key: "group:" + n, Kind: "state", Severity: "moyenne", Title: "Groupe " + n, Fingerprint: "1:"}
			if classified {
				o.Expected, o.Inert, o.Reason = true, true, "compte système (UID 1), sans shell de connexion ni mot de passe"
				g.Expected, g.Inert, g.Reason = true, true, "groupe système (GID 1), sans membre"
			}
			out = append(out, o, g)
		}
		return out
	}
	if _, err := s.RecordIntrusion(ctx, "srv1", map[string]bool{"comptes": true}, obs(false), at); err != nil {
		t.Fatal(err)
	}
	// Un lot validé : le contrôle passe sous surveillance, le reste attend.
	if _, err := s.db.ExecContext(ctx, `UPDATE intrusion_baselines SET validated_at=? WHERE node='srv1' AND key='user:debian'`, ts(at)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE intrusion_checks SET validated_at=? WHERE node='srv1'`, ts(at)); err != nil {
		t.Fatal(err)
	}
	sigs, err := s.RecordIntrusion(ctx, "srv1", map[string]bool{"comptes": true}, obs(true), at.Add(24*time.Hour))
	if err != nil || len(sigs) != 0 {
		t.Fatalf("reclasser ne signale rien : %+v %v", sigs, err)
	}
	pend, _ := s.PendingBaseline(ctx, "srv1")
	review, expected := SplitPending(pend)
	lots := PendingLots(pend)
	if len(review) != 0 || len(expected) != 8 || len(lots) != 1 || lots[0].ID != "origine" {
		t.Fatalf("à regarder %d, attendus %d, lots %+v", len(review), len(expected), lots)
	}
}

// Relecture de la fusion avec le chart en secondaire : un pod qui lit tout un cluster
// n'envoie jamais de contrôle d'intrusion (il ne lirait que son conteneur). Il n'est pas
// listé « non contrôlé » pour toujours, avec une raison fausse ; une machine secondaire, si.
func TestUncontrolledSkipsWholeClusterPods(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	for _, name := range []string{"prod", "srv2"} {
		secret, _, err := st.CreateJoinToken(ctx, time.Hour)
		must(t, err)
		must(t, st.JoinNode(ctx, secret, name, "clé-"+name, "v0.20.0"))
	}
	must(t, st.ReplaceKubeCoverage(ctx, "prod", &report.KubeCluster{Cluster: "prod", Nodes: []string{"n1", "n2"}}))
	ns, err := st.IntrusionNodes(ctx, WholeFleet)
	must(t, err)
	if len(ns) != 1 || ns[0].Node != "srv2" || ns[0].Uncontrolled == "" {
		t.Fatalf("seul le secondaire machine est non contrôlé : %+v", ns)
	}
}
