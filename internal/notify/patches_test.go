package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

type patchEnv struct {
	t      *testing.T
	st     *store.Store
	n      *Notifier
	bodies []string
}

func newPatchEnv(t *testing.T) *patchEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &patchEnv{t: t, st: st}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.bodies = append(e.bodies, string(b))
	}))
	t.Cleanup(srv.Close)
	hooks, err := ParseHooks("discord:" + srv.URL + "/d")
	if err != nil {
		t.Fatal(err)
	}
	e.n = &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Min: store.PriorityUrgent, Link: "https://argonis.exemple.org", Patch: true}
	return e
}

func (e *patchEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// vuln : une faille KEV (priorité urgente) ou moyenne, sur la cible « api », sans correctif.
func (e *patchEnv) vuln(id, pkg string, score float64, kev bool, fixed string) {
	ctx := context.Background()
	e.must(e.st.ReplacePackages(ctx, "image:api", []store.Pkg{{Ecosystem: "npm", Name: pkg, Version: "1.0.0"}}, ""))
	e.must(e.st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:api", Kind: "container", Name: "api", Source: "image:api", CoolifyGit: "moi/api"}}, ""))
	e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: id, Severity: "HIGH", Score: score, CVEs: []string{"CVE-" + id}}))
	e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: pkg, Version: "1.0.0"}, []store.PkgVuln{{VulnID: id, Fixed: fixed}}))
	if kev {
		e.must(e.st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-" + id}}))
	}
}

func (e *patchEnv) content() string {
	var d struct{ Content string }
	_ = json.Unmarshal([]byte(e.bodies[len(e.bodies)-1]), &d)
	return d.Content
}

// Premier passage : amorçage silencieux, même avec des failles déjà corrigeables.
// Puis une transition « sans correctif » → corrigeable est signalée une seule fois.
func TestPatchesPrimeTransitionOnce(t *testing.T) {
	ctx := context.Background()
	e := newPatchEnv(t)
	now := time.Now()
	e.vuln("GHSA-axios", "axios", 9.8, true, "") // KEV : priorité haute (< 70), donc pas urgente pour Run

	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if len(e.bodies) != 0 {
		t.Fatalf("amorçage : %d envoi(s)", len(e.bodies))
	}
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if len(e.bodies) != 0 {
		t.Fatalf("rien n'a changé : %d envoi(s)", len(e.bodies))
	}

	e.vuln("GHSA-axios", "axios", 9.8, true, "1.0.1")
	e.must(WatchPatches(ctx, e.st, e.n, true, now.Add(time.Hour)))
	if len(e.bodies) != 0 {
		t.Fatalf("la veille des correctifs ne pousse plus de message (Run s'en charge quand c'est à faire maintenant) : %d envoi(s)", len(e.bodies))
	}
	e.must(WatchPatches(ctx, e.st, e.n, true, now.Add(2*time.Hour)))
	log, err := e.st.PatchLog(ctx, now)
	if err != nil || len(log) != 1 || log[0].Kind != "vuln" || log[0].Subject != "api" ||
		!strings.Contains(log[0].Summary, "axios") || !strings.Contains(log[0].Summary, "1.0.1") {
		t.Errorf("journal : %+v %v", log, err)
	}
}

// Une faille non pertinente par sa priorité (basse, ni KEV ni exposée) n'alerte pas.
func TestPatchesIgnoresLowPriority(t *testing.T) {
	ctx := context.Background()
	e := newPatchEnv(t)
	e.vuln("GHSA-low", "lodash", 2, false, "")
	e.must(WatchPatches(ctx, e.st, e.n, true, time.Now()))
	e.vuln("GHSA-low", "lodash", 2, false, "1.0.1")
	e.must(WatchPatches(ctx, e.st, e.n, true, time.Now()))
	if len(e.bodies) != 0 {
		t.Errorf("%d envoi(s) pour une faille basse", len(e.bodies))
	}
}

// Désactivé : rien ne part, mais l'état et le journal restent à jour, donc réactiver
// ne déclenche pas de déluge.
func TestPatchesDisabledStillTracks(t *testing.T) {
	ctx := context.Background()
	e := newPatchEnv(t)
	now := time.Now()
	e.vuln("GHSA-axios", "axios", 9.8, true, "")
	e.must(WatchPatches(ctx, e.st, e.n, false, now))
	e.vuln("GHSA-axios", "axios", 9.8, true, "1.0.1")
	e.must(WatchPatches(ctx, e.st, e.n, false, now))
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if len(e.bodies) != 0 {
		t.Errorf("%d envoi(s) alors que désactivé", len(e.bodies))
	}
	if log, _ := e.st.PatchLog(ctx, now.Add(-time.Hour)); len(log) != 1 {
		t.Errorf("journal : %+v", log)
	}
}

// Sans destination, le journal est quand même tenu (le dashboard l'affiche).
func TestPatchesWithoutNotifier(t *testing.T) {
	ctx := context.Background()
	e := newPatchEnv(t)
	now := time.Now()
	e.vuln("GHSA-axios", "axios", 9.8, true, "")
	e.must(WatchPatches(ctx, e.st, nil, true, now))
	e.vuln("GHSA-axios", "axios", 9.8, true, "1.0.1")
	e.must(WatchPatches(ctx, e.st, nil, true, now))
	if log, _ := e.st.PatchLog(ctx, now.Add(-time.Hour)); len(log) != 1 || !log[0].Urgent {
		t.Errorf("journal : %+v", log)
	}
}

// Une nouvelle version d'une image ou d'un chart va au journal et à la page des mises à jour,
// une seule fois, sans message ; l'amorçage est silencieux.
func TestPatchesNewVersion(t *testing.T) {
	ctx := context.Background()
	e := newPatchEnv(t)
	now := time.Now()
	bump := func(latest string) store.Bump {
		return store.Bump{
			ID: "b1", Scope: "conteneurs", Kind: "image", Name: "traefik", Current: "3.1.0", Latest: latest, Type: "minor",
			Owner: "traefik", Namespace: "kube-system", URL: "https://github.com/traefik/traefik/releases/tag/v" + latest,
			FirstSeen: now, CheckedAt: now,
		}
	}
	floating := store.Bump{ID: "b2", Scope: "conteneurs", Kind: "image", Name: "redis", Current: "latest", Latest: "8.0", Floating: true, FirstSeen: now, CheckedAt: now}
	action := store.Bump{ID: "b3", Scope: "infra", Kind: "github-action", Name: "actions/checkout", Current: "v3", Latest: "v4", Type: "major", FirstSeen: now, CheckedAt: now}

	e.must(e.st.ReplaceBumps(ctx, "conteneurs", []store.Bump{bump("3.2.0"), floating}))
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if len(e.bodies) != 0 {
		t.Fatalf("amorçage : %d envoi(s)", len(e.bodies))
	}
	e.must(e.st.ReplaceBumps(ctx, "conteneurs", []store.Bump{bump("3.3.0"), floating}))
	e.must(e.st.ReplaceBumps(ctx, "infra", []store.Bump{action}))
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if len(e.bodies) != 0 {
		t.Fatalf("une nouvelle version n'est jamais poussée (ce n'est pas une urgence) : %d envoi(s)", len(e.bodies))
	}
	log, err := e.st.PatchLog(ctx, now.Add(-time.Hour))
	if err != nil || len(log) != 1 || log[0].Kind != "version" || log[0].Subject != "traefik" ||
		!strings.Contains(log[0].Summary, "3.1.0") || !strings.Contains(log[0].Summary, "3.3.0") {
		t.Errorf("journal : %+v %v (flottante et action ne comptent pas)", log, err)
	}
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if log, _ := e.st.PatchLog(ctx, now.Add(-time.Hour)); len(log) != 1 {
		t.Errorf("journal dupliqué : %+v", log)
	}
}

// Une faille que Run signale dans le même tour (urgente, jamais signalée) ne l'est pas
// deux fois : Run s'en charge, la veille des correctifs se tait.
func TestPatchesNoDoubleWithRun(t *testing.T) {
	ctx := context.Background()
	e := newPatchEnv(t)
	e.n.Min = store.PriorityHigh
	now := time.Now()
	e.vuln("GHSA-axios", "axios", 9.8, true, "")
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	e.vuln("GHSA-axios", "axios", 9.8, true, "1.0.1")
	e.must(WatchPatches(ctx, e.st, e.n, true, now))
	if len(e.bodies) != 0 {
		t.Fatalf("la veille doublonne Run : %d envoi(s)", len(e.bodies))
	}
	e.must(e.n.Run(ctx))
	if len(e.bodies) != 1 {
		t.Errorf("Run : %d envoi(s)", len(e.bodies))
	}
}
