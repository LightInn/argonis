package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

var reportWeek = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// Le format du rapport est verrouillé ici, comme celui des alertes par TestAlertFormat.
func TestReportFormat(t *testing.T) {
	r := Report{
		From: reportWeek.AddDate(0, 0, -6), To: reportWeek, Fixed: 12, New: 1,
		Urgent: []string{"Mettre à jour l'image nginx (blog)", "a", "b", "c", "d", "e", "f"}, Others: 3, Maintenance: 4,
		Waiting: 40, WaitingKEV: 1, Silent: []string{"vps2"}, Unverified: []string{"xenos"}, Signals: 2, Link: "https://a.fr/",
	}
	want := strings.Join([]string{
		"ARGONIS · semaine du 15 déc. au 21 déc.",
		"Cette semaine : 12 failles corrigées, 1 faille apparue.",
		"À faire : 10 gestes, dont 7 urgents (et 4 d'entretien).",
		"- Mettre à jour l'image nginx (blog)",
		"- a", "- b", "- c", "- d",
		"+ 2 autres urgents",
		"Attend l'éditeur : 40 failles sans correctif publié (dont 1 exploitée).",
		"Machines silencieuses : vps2.",
		"Contrôle d'intrusion non vérifié : xenos.",
		"Intrusion : 2 signaux à examiner.",
		"https://a.fr/correctifs",
	}, "\n")
	if got := r.Text(); got != want {
		t.Fatalf("obtenu :\n%s\nattendu :\n%s", got, want)
	}
	if strings.HasPrefix(r.Text(), "ARGONIS [") {
		t.Error("le format « ARGONIS [score/10] » est réservé aux alertes")
	}
	if n := strings.Count(r.Text(), "\n") + 1; n > 15 {
		t.Errorf("le rapport doit tenir en un écran : %d lignes", n)
	}
}

func TestQuietReportSaysNothingToDo(t *testing.T) {
	r := Report{From: reportWeek.AddDate(0, 0, -6), To: reportWeek, Fixed: 3, Waiting: 2, Maintenance: 1, Checked: true}
	want := "ARGONIS · semaine du 15 déc. au 21 déc.\n" +
		"Rien à faire : aucun geste en attente, toutes les machines répondent et sont vérifiées.\n" +
		"Cette semaine : 3 failles corrigées, 0 faille apparue.\n" +
		"Entretien : 1 geste, sans faille qui vous concerne.\n" +
		"Attend l'éditeur : 2 failles sans correctif publié."
	if !r.Quiet() || r.Text() != want {
		t.Fatalf("%q", r.Text())
	}
	r.Checked = false // contrôle d'intrusion coupé ou jamais passé : ne pas dire « vérifiées »
	if !strings.Contains(r.Text(), "toutes les machines répondent.\n") {
		t.Errorf("%q", r.Text())
	}
	if (Report{Silent: []string{"x"}}).Quiet() || (Report{Unverified: []string{"x"}}).Quiet() || (Report{Signals: 1}).Quiet() {
		t.Error("une machine muette, non vérifiée ou un signal d'intrusion n'est pas « rien à faire »")
	}
}

func TestBuildReportReadsThePlan(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:api", []store.Pkg{{Ecosystem: "npm", Name: "axios", Version: "1.0.0"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:api", Kind: "container", Name: "api", Source: "image:api", CoolifyGit: "moi/api"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-axios", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-11"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "axios", Version: "1.0.0"}, []store.PkgVuln{{VulnID: "GHSA-axios", Fixed: "1.0.1"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-11"}}))
	r, err := BuildReport(ctx, st, time.Now(), "", true)
	must(err)
	if r.Quiet() || len(r.Urgent) != 1 || !strings.Contains(r.Urgent[0], "api") || r.Checked {
		t.Fatalf("%+v", r)
	}

	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(b, &got)
	}))
	defer srv.Close()
	hooks, _ := ParseHooks("json:" + srv.URL)
	n := &Notifier{Store: st, Sender: NewSender("test")}
	must(n.SendReport(ctx, hooks[0], r))
	if got["report"] != true || !strings.HasPrefix(got["text"].(string), "ARGONIS · semaine du") {
		t.Fatalf("%v", got)
	}
}

// « Vérifiées » ne se dit que si le contrôle d'intrusion a vérifié les machines ; coupé, ses
// anciens passages ne rendent aucune machine « non vérifiée ».
func TestReportChecksOnlyWithIntrusionControl(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	now := time.Now()
	if err := st.SaveIntrusionRun(ctx, store.IntrusionRun{Node: "vps1", StartedAt: now.Add(-time.Hour), FinishedAt: now.Add(-50 * time.Minute), OK: true}); err != nil {
		t.Fatal(err)
	}
	r, err := BuildReport(ctx, st, now, "", true)
	if err != nil || !r.Checked || len(r.Unverified) != 0 || !strings.Contains(r.Text(), "répondent et sont vérifiées.") {
		t.Fatalf("contrôle actif et récent : %+v %v", r, err)
	}
	later := now.Add(72 * time.Hour) // passage trop ancien
	if r, _ = BuildReport(ctx, st, later, "", true); r.Quiet() || len(r.Unverified) != 1 {
		t.Fatalf("contrôle actif mais ancien : %+v", r)
	}
	if r, _ = BuildReport(ctx, st, later, "", false); !r.Quiet() || r.Checked || strings.Contains(r.Text(), "vérifiées") {
		t.Fatalf("contrôle coupé : %+v", r)
	}
}
