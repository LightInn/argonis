package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

var reportWeek = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// Le format du rapport est verrouillé ici, comme celui des alertes par TestAlertFormat. Trois
// semaines types, telles que le propriétaire les lit le lundi matin sur son téléphone.
func TestReportFormat(t *testing.T) {
	from := reportWeek.AddDate(0, 0, -6)
	for name, c := range map[string]struct {
		r    Report
		want []string
	}{
		"calme": {
			Report{From: from, To: reportWeek, Fixed: 3, Waiting: 2, Maintenance: 1, Checked: true, Link: "https://a.fr"},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"Rien à faire : toutes les machines répondent et sont vérifiées.",
				"Entretien : 1 geste, sans faille qui vous concerne.",
				"Corrigé : 3 failles cette semaine.",
				"Éditeur : 2 failles sans correctif publié.",
				"https://a.fr/correctifs",
			},
		},
		"chargée": {
			Report{
				From: from, To: reportWeek, Fixed: 12, New: 4, Others: 3, Maintenance: 2, Waiting: 40, WaitingKEV: 1, Checked: true, Link: "https://a.fr/",
				Urgent:  []string{"Mettre à jour l'image nginx (blog)", "Mettre à jour les paquets système de db1", "Reconstruire l'image api sur une base à jour (shop)", "Mettre à jour axios 0.21.1 → 1.7.4 (front)"},
				Signals: 2, Added: []string{"vps3"},
			},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"À faire : 4 gestes urgents, 3 autres (et 2 d'entretien).",
				"• Mettre à jour l'image nginx (blog)",
				"• Mettre à jour les paquets système de db1",
				"• Reconstruire l'image api sur une base à jour (shop)",
				"Corrigé : 12 failles cette semaine (4 nouvelles).",
				"Machines : 2 signaux d'intrusion à examiner · vps3 ajoutée.",
				"Éditeur : 40 failles sans correctif publié (dont 1 exploitée).",
				"https://a.fr/correctifs",
			},
		},
		"décidés": {
			Report{From: from, To: reportWeek, Others: 1, Decided: 2, Checked: true},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"À faire : 1 geste, rien d'urgent ; 2 gestes décidés (en cours, reportés ou acceptés).",
				"Corrigé : rien cette semaine.",
				"Machines : répondent et sont vérifiées.",
			},
		},
		// Argonis en retard : jamais urgent, la semaine reste calme, mais la ligne Machines le dit.
		"calme, Argonis en retard": {
			Report{From: from, To: reportWeek, Checked: true, Maintenance: 1, Behind: []string{"srv-a (5 versions)", "srv-b (4 versions)"}},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"Rien à faire : toutes les machines répondent et sont vérifiées.",
				"Entretien : 1 geste, sans faille qui vous concerne.",
				"Corrigé : rien cette semaine.",
				"Machines : Argonis en retard sur srv-a (5 versions), srv-b (4 versions).",
			},
		},
		"machine muette": {
			Report{From: from, To: reportWeek, Fixed: 0, New: 0, Silent: []Silence{{"vps2", "3 j"}}, Unverified: []string{"srv-a"}, Checked: true},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"Rien à faire : aucun geste en attente.",
				"Corrigé : rien cette semaine.",
				"Machines : vps2 muette depuis 3 j · srv-a non vérifiée.",
			},
		},
		// Un dossier ne parle que de ses cibles : ni « toutes les machines répondent », qu'il ne
		// vérifie pas, ni ligne Machines.
		"calme d'un dossier": {
			Report{From: from, To: reportWeek, Fixed: 2, Waiting: 1, Checked: true, Folder: "client-a", Link: "https://a.fr"},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc. · dossier client-a",
				"Rien à faire : aucun geste en attente.",
				"Corrigé : 2 failles cette semaine.",
				"Éditeur : 1 faille sans correctif publié.",
				"https://a.fr/correctifs?dossier=client-a", // le lien ouvre le dossier
			},
		},
		// Rien à faire, mais un signal d'intrusion : le verdict s'écrit comme celui d'un dossier
		// calme, l'entretien et les décisions sur leur ligne.
		"rien à faire, un signal": {
			Report{From: from, To: reportWeek, Maintenance: 2, Decided: 1, Signals: 1, Checked: true},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"Rien à faire : aucun geste en attente.",
				"Entretien : 2 gestes, sans faille qui vous concerne.",
				"Décidé : 1 geste décidé (en cours, reporté ou accepté).",
				"Corrigé : rien cette semaine.",
				"Machines : 1 signal d'intrusion à examiner.",
			},
		},
		"calme d'un dossier, entretien": {
			Report{From: from, To: reportWeek, Maintenance: 2, Checked: true, Folder: "client-a"},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc. · dossier client-a",
				"Rien à faire : aucun geste en attente.",
				"Entretien : 2 gestes, sans faille qui vous concerne.",
				"Corrigé : rien cette semaine.",
			},
		},
		"chargée d'un dossier": {
			Report{
				From: from, To: reportWeek, Fixed: 5, New: 2, Others: 1, Checked: true, Folder: "client-a",
				Urgent: []string{"Mettre à jour l'image nginx (shop)", "Mettre à jour vite 5.0 → 5.1 (shop)"},
			},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc. · dossier client-a",
				"À faire : 2 gestes urgents, 1 autre.",
				"• Mettre à jour l'image nginx (shop)",
				"• Mettre à jour vite 5.0 → 5.1 (shop)",
				"Corrigé : 5 failles cette semaine (2 nouvelles).",
			},
		},
		// QA tour 8 : le rapport d'une équipe dit ce qu'elle reconstruit, et dans quel dépôt.
		"dossier, images à reconstruire": {
			Report{
				From: from, To: reportWeek, Others: 1, Checked: true, Folder: "paiement",
				Rebuild: []string{"forge.exemple.fr/paiement/api"},
			},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc. · dossier paiement",
				"À faire : 1 geste, rien d'urgent.",
				"À reconstruire par vous : dépôt forge.exemple.fr/paiement/api.",
				"Corrigé : rien cette semaine.",
			},
		},
		// Toute la flotte : les dépôts sont ceux de toutes les équipes, la ligne n'y est pas.
		"flotte, images à reconstruire": {
			Report{From: from, To: reportWeek, Others: 1, Checked: true, Rebuild: []string{"forge.exemple.fr/paiement/api"}},
			[]string{
				"ARGONIS · semaine du 15 déc. au 21 déc.",
				"À faire : 1 geste, rien d'urgent.",
				"Corrigé : rien cette semaine.",
				"Machines : répondent et sont vérifiées.",
			},
		},
	} {
		got := c.r.Text()
		if want := strings.Join(c.want, "\n"); got != want {
			t.Errorf("semaine %s, obtenu :\n%s\nattendu :\n%s", name, got, want)
		}
		if strings.HasPrefix(got, "ARGONIS [") || strings.Contains(got, "CVE-") {
			t.Errorf("semaine %s : ni « ARGONIS [score/10] » (réservé aux alertes) ni CVE", name)
		}
	}
}

// Les dépôts à reconstruire d'un dossier viennent des images des gestes à faire, étiquette OCI
// seulement ; trois nommés, puis comptés.
func TestReportRebuildRepos(t *testing.T) {
	var r Report
	addPlan(&r, store.ActionPlan{Actions: []store.Action{
		{Kind: store.ActOSEnd, Builds: []store.ActionBuild{
			{Image: "a", Repo: "forge.exemple.fr/p/a", Labeled: true}, {Image: "b"}, {Image: "c", Repo: "github.com/o/c"},
		}},
		{Kind: store.ActRebuild, Builds: []store.ActionBuild{
			{Image: "d", Repo: "forge.exemple.fr/p/a", Labeled: true}, {Image: "e", Repo: "forge.exemple.fr/p/e", Labeled: true},
		}},
	}})
	if !slices.Equal(r.Rebuild, []string{"forge.exemple.fr/p/a", "forge.exemple.fr/p/e"}) {
		t.Fatalf("dépôts : %v", r.Rebuild)
	}
	r.Rebuild = append(r.Rebuild, "x/1", "x/2")
	if l := r.rebuildLine(); l != "À reconstruire par vous : dépôts forge.exemple.fr/p/a, forge.exemple.fr/p/e, x/1 +1." {
		t.Errorf("ligne : %q", l)
	}
}

// Dix lignes au plus, même la semaine la plus chargée, et des lignes courtes.
func TestReportFitsAPhone(t *testing.T) {
	var many []string
	for i := range 30 {
		many = append(many, fmt.Sprintf("Mettre à jour une image au nom très long numéro %d de cette installation (projet-%d)", i, i))
	}
	r := Report{
		From: reportWeek.AddDate(0, 0, -6), To: reportWeek, Fixed: 1000, New: 900, Urgent: many, Others: 50, Maintenance: 20,
		Waiting: 400, WaitingKEV: 30, Silent: []Silence{{"a", "3 j"}, {"b", "3 j"}, {"c", "3 j"}, {"d", ""}},
		Unverified: []string{"e", "f", "g", "h", "i"}, Signals: 12, Added: []string{"j", "k"}, Link: "https://argonis.exemple.fr",
	}
	lines := strings.Split(r.Text(), "\n")
	if len(lines) > reportMax {
		t.Errorf("%d lignes :\n%s", len(lines), r.Text())
	}
	if !strings.Contains(r.Text(), "Machines : a, b, c +1 muettes · e, f, g +2 non vérifiées · 12 signaux d'intrusion à examiner · j, k ajoutées.") ||
		!strings.Contains(r.Text(), "30 gestes urgents") {
		t.Errorf("les machines et gestes en trop sont comptés :\n%s", r.Text())
	}
}

func TestQuietReportSaysNothingToDo(t *testing.T) {
	r := Report{From: reportWeek.AddDate(0, 0, -6), To: reportWeek, Fixed: 3}
	if !r.Quiet() || !strings.Contains(r.Text(), "Rien à faire : toutes les machines répondent.\n") {
		t.Fatalf("contrôle d'intrusion coupé ou jamais passé : ne pas dire « vérifiées » : %q", r.Text())
	}
	if (Report{Silent: []Silence{{Name: "x"}}}).Quiet() || (Report{Unverified: []string{"x"}}).Quiet() || (Report{Signals: 1}).Quiet() {
		t.Error("une machine muette, non vérifiée ou un signal d'intrusion n'est pas « rien à faire »")
	}
	// Une cible jamais lue : pas de « rien à faire », ses failles sont inconnues.
	if u := (Report{From: r.From, To: r.To, Unread: 3, Maintenance: 1}); !u.Quiet() || strings.Contains(u.Text(), "Rien à faire") ||
		!strings.Contains(u.Text(), "Rien à corriger dans ce qui a été lu : 3 cibles non lues, leurs failles sont inconnues.") {
		t.Errorf("cibles non lues : %q", u.Text())
	}
	// Une source entière muette (API refusée) : nommée, même sans cible non lue.
	if u := (Report{From: r.From, To: r.To, Sources: []string{"Kubernetes du cluster prod"}}); strings.Contains(u.Text(), "Rien à faire") ||
		!strings.Contains(u.Text(), "Rien à corriger dans ce qui a été lu, mais Kubernetes du cluster prod n'a pas été lu en entier : leurs failles sont inconnues.") {
		t.Errorf("source non lue : %q", u.Text())
	}
	r.Added = []string{"vps3"}
	if !strings.Contains(r.Text(), "Machines : vps3 ajoutée.") {
		t.Errorf("une machine ajoutée se dit même une semaine calme : %q", r.Text())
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
