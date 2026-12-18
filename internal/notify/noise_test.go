package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
)

// noiseEnv : un notifieur vers un seul hook qui compte les messages reçus, et une horloge réglable.
type noiseEnv struct {
	t     *testing.T
	st    *store.Store
	n     *Notifier
	calls int
	now   time.Time

	pkgs    map[string][]store.Pkg
	targets []store.Target
	kevs    []intel.KEV
}

func newNoiseEnv(t *testing.T) *noiseEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &noiseEnv{t: t, st: st, now: time.Now(), pkgs: map[string][]store.Pkg{}}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { e.calls++ }))
	t.Cleanup(srv.Close)
	hooks, err := ParseHooks("json:" + srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	e.n = &Notifier{Store: st, Sender: NewSender("test"), Hooks: hooks, Min: store.PriorityMedium, Now: func() time.Time { return e.now }}
	return e
}

func (e *noiseEnv) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

// add : une faille critique corrigée (ou non) du paquet pkg sur la cible id ; exposed lui donne un domaine public.
func (e *noiseEnv) add(target, pkg, vuln string, kev, exposed bool, fixed string) {
	ctx := context.Background()
	fqdn := ""
	if exposed {
		fqdn = "https://" + target + ".exemple.org"
	}
	e.pkgs["image:"+target] = append(e.pkgs["image:"+target], store.Pkg{Ecosystem: "npm", Name: pkg, Version: "1.0.0"})
	e.targets = append(e.targets, store.Target{ID: "vps1/container:" + target, Kind: "container", Name: target, Source: "image:" + target, CoolifyGit: "moi/" + target, CoolifyFQDN: fqdn})
	for src, ps := range e.pkgs {
		e.must(e.st.ReplacePackages(ctx, src, ps, ""))
	}
	e.must(e.st.SyncTargets(ctx, "vps1", e.targets, ""))
	e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: vuln, Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-" + vuln}}))
	e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: pkg, Version: "1.0.0"}, []store.PkgVuln{{VulnID: vuln, Fixed: fixed}}))
	if kev {
		e.kevs = append(e.kevs, intel.KEV{CVE: "CVE-" + vuln})
		e.must(e.st.ReplaceKEV(ctx, e.kevs))
	}
}

// Une faille critique corrigée, mais ni exploitée en vrai ni exposée, ne vaut pas un message :
// elle attend la maintenance, le dashboard la montre.
func TestNoAlertWhenNothingIsUrgentNow(t *testing.T) {
	e := newNoiseEnv(t)
	e.n.Min = store.PriorityMedium // la priorité (39) passe le seuil : seul « maintenant » doit la retenir
	e.add("mongodb", "brotli", "GHSA-a", false, false, "1.1")
	e.must(e.n.Run(context.Background()))
	if e.calls != 0 {
		t.Fatalf("%d message(s) pour une faille ni exploitée ni exposée", e.calls)
	}
}

// Une faille déjà signalée ne l'est pas de nouveau parce qu'elle apparaît sur une autre cible
// (un nouvel environnement éphémère, un slot, un pod de plus).
func TestSameVulnOnAnotherTargetIsNotRepeated(t *testing.T) {
	e := newNoiseEnv(t)
	e.add("slot1", "vite", "GHSA-v", true, true, "5.1")
	e.must(e.n.Run(context.Background()))
	if e.calls != 1 {
		t.Fatalf("première alerte : %d", e.calls)
	}
	e.add("slot2", "vite", "GHSA-v", true, true, "5.1")
	e.must(e.n.Run(context.Background()))
	if e.calls != 1 {
		t.Fatalf("%d message(s) : la même faille sur une autre cible est répétée", e.calls)
	}
}

// Au plus un message par jour et par destination, sauf pour ce qui est exploité en vrai ET
// exposé : le reste est groupé dans le suivant, rien n'est perdu.
func TestAtMostOneMessagePerDay(t *testing.T) {
	e := newNoiseEnv(t)
	ctx := context.Background()
	e.add("a", "pkga", "GHSA-1", true, false, "2.0") // exploitée, corrigeable : un message
	e.must(e.n.Run(ctx))
	if e.calls != 1 {
		t.Fatalf("premier message : %d", e.calls)
	}
	e.add("b", "pkgb", "GHSA-2", false, true, "2.0") // exposée, corrigeable
	e.must(e.n.Run(ctx))
	if e.calls != 1 {
		t.Fatalf("%d messages le même jour pour une faille qui peut attendre", e.calls)
	}
	e.now = e.now.Add(25 * time.Hour)
	e.must(e.n.Run(ctx))
	if e.calls != 2 {
		t.Fatalf("la faille retenue doit partir le lendemain : %d", e.calls)
	}
}

// Exploitée en vrai et exposée : on ne fait pas attendre, même si un message est déjà parti.
func TestExploitedAndExposedBypassesTheDailyLimit(t *testing.T) {
	e := newNoiseEnv(t)
	ctx := context.Background()
	e.add("a", "pkga", "GHSA-1", true, false, "2.0")
	e.must(e.n.Run(ctx))
	e.add("b", "pkgb", "GHSA-2", true, true, "2.0")
	e.must(e.n.Run(ctx))
	if e.calls != 2 {
		t.Fatalf("une faille exploitée et exposée doit partir tout de suite : %d", e.calls)
	}
}
