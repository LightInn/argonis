package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// openEnv : une machine db1 et ses bases, sans aucune faille, et une destination qui garde le
// texte de chaque message.
type openEnv struct {
	t   *testing.T
	st  *store.Store
	n   *Notifier
	now time.Time
	got []string
}

func newOpenEnv(t *testing.T, addrs []string) *openEnv {
	t.Helper()
	e := &openEnv{t: t, st: storetest.Open(t), now: time.Now()}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var b struct {
			Text string `json:"text"`
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &b)
		e.got = append(e.got, b.Text)
	}))
	t.Cleanup(srv.Close)
	hooks, err := ParseHooks("json:" + srv.URL)
	e.must(err)
	e.n = &Notifier{Store: e.st, Sender: NewSender("test"), Hooks: hooks, Link: "https://a.fr", Now: func() time.Time { return e.now }}
	ctx := context.Background()
	e.must(e.st.ReplacePackages(ctx, "host:db1", []store.Pkg{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}, ""))
	e.must(e.st.SyncTargets(ctx, "db1", []store.Target{{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1", Addresses: addrs}}, ""))
	return e
}

func (e *openEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// services : PostgreSQL à l'écoute sur pg ; redis non vide : Redis à l'écoute là, sans mot de passe.
func (e *openEnv) services(pg, redis string) {
	svcs := []report.Service{{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: []string{pg}, Binaries: []string{"postgresql-15"}}}
	if redis != "" {
		svcs = append(svcs, report.Service{
			Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: "running", Listen: []string{redis}, Binaries: []string{"redis-server"},
			Config: &report.ServiceConfig{Risks: []report.ConfigLine{{Code: services.RiskNoPassword, File: "/etc/redis/redis.conf", Line: 4}}},
		})
	}
	e.must(e.st.ReplaceServices(context.Background(), "db1/host", svcs))
}

// run : un tour d'alertes ; rend le message envoyé ("" : aucun).
func (e *openEnv) run() string {
	e.t.Helper()
	before := len(e.got)
	e.must(e.n.Run(context.Background()))
	switch len(e.got) - before {
	case 0:
		return ""
	case 1:
		return e.got[before]
	}
	e.t.Fatalf("%d messages en un tour", len(e.got)-before)
	return ""
}

var exposureHeader = regexp.MustCompile(`^ARGONIS \[\d+\.\d/10\] #EXPOSITION - db1$`)

// Une base ouverte sur Internet alerte sans aucune faille, au format des alertes, une seule
// fois ; fermée puis rouverte, elle alerte de nouveau.
func TestOpenDatabaseAlertsOnce(t *testing.T) {
	e := newOpenEnv(t, nil) // secondaire plus ancien : l'adresse d'écoute fait foi
	e.services("0.0.0.0:5432", "")
	msg := e.run()
	lines := strings.Split(msg, "\n")
	if len(lines) != 3 || !exposureHeader.MatchString(lines[0]) || !strings.HasPrefix(lines[2], "https://a.fr/correctifs#expose-") || !strings.HasSuffix(lines[2], " (à fermer)") ||
		!strings.HasPrefix(lines[1], "Fermer PostgreSQL à Internet sur db1 (port 5432 ouvert). Joignable de tout Internet") {
		t.Fatalf("alerte :\n%s", msg)
	}
	if lines[0] != "ARGONIS [9.0/10] #EXPOSITION - db1" {
		t.Errorf("score : %q", lines[0])
	}
	e.now = e.now.Add(3 * 24 * time.Hour)
	if msg := e.run(); msg != "" {
		t.Fatalf("annoncée deux fois :\n%s", msg)
	}
	e.services("127.0.0.1:5432", "")
	if msg := e.run(); msg != "" {
		t.Fatalf("base fermée :\n%s", msg)
	}
	e.services("0.0.0.0:5432", "")
	if msg := e.run(); !strings.Contains(msg, "#EXPOSITION - db1") {
		t.Fatalf("rouverte, pas réannoncée : %q", msg)
	}
}

// Une base sans mot de passe n'attend pas : elle passe même si un message est parti dans la
// journée. Une base protégée attend le message du jour, comme une faille.
func TestOpenDatabaseDailyLimit(t *testing.T) {
	e := newOpenEnv(t, []string{"203.0.113.7"})
	e.services("127.0.0.1:5432", "0.0.0.0:6379")
	if msg := e.run(); !strings.HasPrefix(msg, "ARGONIS [10.0/10] #EXPOSITION - db1\nFermer Redis à Internet sur db1 (port 6379 ouvert, sans mot de passe). N'importe qui y entre") {
		t.Fatalf("Redis sans mot de passe :\n%s", msg)
	}
	e.now = e.now.Add(time.Hour)
	e.services("0.0.0.0:5432", "0.0.0.0:6379")
	if msg := e.run(); msg != "" {
		t.Fatalf("PostgreSQL protégé, une heure après le message précédent :\n%s", msg)
	}
	e.now = e.now.Add(24 * time.Hour)
	if msg := e.run(); !strings.HasPrefix(msg, "ARGONIS [9.0/10] #EXPOSITION - db1\nFermer PostgreSQL") || strings.Contains(msg, "Redis") {
		t.Fatalf("message du jour suivant :\n%s", msg)
	}
	// Un premier message parti, une base sans mot de passe qui ouvre une heure après passe aussitôt.
	e = newOpenEnv(t, []string{"203.0.113.7"})
	e.services("0.0.0.0:5432", "")
	if msg := e.run(); !strings.Contains(msg, "Fermer PostgreSQL") {
		t.Fatalf("premier message :\n%s", msg)
	}
	e.now = e.now.Add(time.Hour)
	e.services("0.0.0.0:5432", "0.0.0.0:6379")
	if msg := e.run(); !strings.Contains(msg, "Fermer Redis") || strings.Contains(msg, "PostgreSQL") {
		t.Fatalf("Redis sans mot de passe, une heure après :\n%s", msg)
	}
}

// Une analyse faite pendant un redémarrage (la base ne tourne pas) ne la fait pas réannoncer.
// Restée fermée plus d'un jour, elle l'est de nouveau quand elle rouvre.
func TestOpenDatabaseRestartIsNotRealerted(t *testing.T) {
	e := newOpenEnv(t, []string{"203.0.113.7"})
	e.services("127.0.0.1:5432", "0.0.0.0:6379")
	if msg := e.run(); !strings.Contains(msg, "Fermer Redis") {
		t.Fatalf("premier message :\n%s", msg)
	}
	e.now = e.now.Add(time.Hour)
	e.services("127.0.0.1:5432", "")
	if msg := e.run(); msg != "" {
		t.Fatalf("Redis arrêté :\n%s", msg)
	}
	e.services("127.0.0.1:5432", "0.0.0.0:6379")
	if msg := e.run(); msg != "" {
		t.Fatalf("Redis redémarré dans la journée, réannoncé :\n%s", msg)
	}
	e.now = e.now.Add(30 * time.Hour)
	e.services("127.0.0.1:5432", "")
	e.must(e.n.Run(context.Background()))
	e.services("127.0.0.1:5432", "0.0.0.0:6379")
	if msg := e.run(); !strings.Contains(msg, "Fermer Redis") {
		t.Fatalf("rouvert après plus d'un jour fermé : %q", msg)
	}
}

// Ni pour une exposition déclarée interne, ni pour une exposition à vérifier (aucune adresse
// publique), ni pour un geste décidé.
func TestOpenDatabaseSilent(t *testing.T) {
	ctx := context.Background()
	e := newOpenEnv(t, []string{"203.0.113.7"})
	e.services("0.0.0.0:5432", "")
	e.must(e.st.SetPlacement(ctx, []string{"db1/host"}, "", store.LabelInternal))
	if msg := e.run(); msg != "" {
		t.Errorf("déclarée interne :\n%s", msg)
	}

	e = newOpenEnv(t, []string{"10.0.0.5", "172.17.0.1"})
	e.services("0.0.0.0:5432", "")
	if msg := e.run(); msg != "" {
		t.Errorf("à vérifier :\n%s", msg)
	}

	e = newOpenEnv(t, []string{"203.0.113.7"})
	e.services("0.0.0.0:5432", "")
	plan, err := e.st.Actions(ctx, "", "")
	e.must(err)
	_, err = e.st.SetActionDecision(ctx, plan.Actions[0].ID, store.StatusAccepted, "pare-feu du fournisseur, port fermé", time.Time{})
	e.must(err)
	if msg := e.run(); msg != "" {
		t.Errorf("risque accepté :\n%s", msg)
	}
}

// Une faille exploitée sans correctif sur la base ouverte part avec son geste : une alerte, pas deux.
func TestOpenDatabaseCarriesItsFinding(t *testing.T) {
	ctx := context.Background()
	e := newOpenEnv(t, nil)
	e.services("0.0.0.0:5432", "")
	e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: "PG-1", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-7"}}))
	e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}, []store.PkgVuln{{VulnID: "PG-1"}}))
	e.must(e.st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-7"}}))
	msg := e.run()
	if strings.Count(msg, "ARGONIS [") != 1 || !strings.Contains(msg, "#EXPOSITION - db1") || !strings.Contains(msg, "PG-1, exploitée en vrai, la touche aussi") {
		t.Fatalf("une alerte pour le geste et sa faille :\n%s", msg)
	}
	if msg := e.run(); msg != "" {
		t.Fatalf("la faille repart seule :\n%s", msg)
	}
}

// Le rapport de la semaine nomme la base ouverte en tête de ses gestes urgents ; une exposition
// à vérifier est un geste à faire, pas de l'entretien.
func TestReportNamesOpenDatabase(t *testing.T) {
	ctx := context.Background()
	e := newOpenEnv(t, []string{"203.0.113.7"})
	e.services("0.0.0.0:5432", "")
	r, err := BuildReport(ctx, e.st, e.now, "https://a.fr", false)
	e.must(err)
	if len(r.Urgent) == 0 || !strings.HasPrefix(r.Urgent[0], "Fermer PostgreSQL à Internet sur db1") {
		t.Fatalf("gestes urgents : %q", r.Urgent)
	}
	if !strings.Contains(r.Text(), "• Fermer PostgreSQL à Internet sur db1") {
		t.Errorf("rapport :\n%s", r.Text())
	}

	e = newOpenEnv(t, []string{"10.0.0.5"})
	e.services("0.0.0.0:5432", "")
	r, err = BuildReport(ctx, e.st, e.now, "", false)
	e.must(err)
	if len(r.Urgent) != 0 || r.Others != 1 || r.Maintenance != 0 {
		t.Errorf("à vérifier : urgents %q, autres %d, entretien %d", r.Urgent, r.Others, r.Maintenance)
	}
}

// Une interface d'administration ouverte (tableau de bord de Coolify publié sur 8000) alerte
// comme une base ouverte, sans aucune faille, avec ses propres mots.
func TestOpenAdminAlerts(t *testing.T) {
	e := newOpenEnv(t, []string{"203.0.113.5"})
	e.must(e.st.SyncTargets(context.Background(), "db1", []store.Target{
		{ID: "db1/host", Kind: store.KindHost, Name: "db1", Source: "host:db1", Addresses: []string{"203.0.113.5"}},
		{ID: "db1/container:coolify", Kind: store.KindContainer, Name: "coolify", Image: "ghcr.io/coollabsio/coolify:4", State: "running", PublicPorts: []string{"0.0.0.0:8000->8080/tcp"}},
	}, ""))
	lines := strings.Split(e.run(), "\n")
	if len(lines) != 3 || lines[0] != "ARGONIS [9.0/10] #EXPOSITION - coolify" || !strings.HasSuffix(lines[2], " (à fermer)") ||
		!strings.HasPrefix(lines[1], "Fermer à Internet l'interface d'administration Coolify sur coolify (port 8000 publié). Joignable de tout Internet : une interface d'administration") {
		t.Fatalf("alerte :\n%s", strings.Join(lines, "\n"))
	}
	if msg := e.run(); msg != "" {
		t.Fatalf("annoncée deux fois :\n%s", msg)
	}
}

// QA 10 : une alerte ne dit sa faille exposée « à vérifier » que si aucune de ses cibles ne
// l'est sûrement ; le webhook générique le porte (exposure_unsure).
func TestAlertExposureUnsure(t *testing.T) {
	unsure := store.Finding{FindingTarget: &store.FindingTarget{Exposed: true, ExposureUnsure: true}}
	sure := store.Finding{FindingTarget: &store.FindingTarget{Exposed: true}}
	hidden := store.Finding{FindingTarget: &store.FindingTarget{}}
	it := Item{Finding: store.Finding{FindingTarget: unsure.FindingTarget, FindingVuln: &store.FindingVuln{}, FindingPackage: &store.FindingPackage{}}}
	it = it.withExposure(hidden)
	it = it.withExposure(unsure)
	if !it.Exposed || !it.ExposureUnsure {
		t.Fatalf("à vérifier : %+v", it)
	}
	body, err := json.Marshal(genericBody(Alert{Items: []Item{it}}, ""))
	if err != nil || !strings.Contains(string(body), `"exposure_unsure":true`) {
		t.Errorf("webhook : %s %v", body, err)
	}
	it = it.withExposure(sure)
	if !it.Exposed || it.ExposureUnsure {
		t.Errorf("une cible sûrement exposée : %+v", it)
	}
	it = it.withExposure(unsure)
	if it.ExposureUnsure {
		t.Errorf("l'hypothèse ne remplace pas le fait : %+v", it)
	}
}
