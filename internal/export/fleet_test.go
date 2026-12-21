package export

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestFleetMarkdown(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:shop", []store.Pkg{{Ecosystem: "npm", Name: "vite", Version: "5"}}, ""))
	must(st.ReplacePackages(ctx, "image:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "1"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/container:shop", Kind: "container", Name: "shop|x", Source: "image:shop", CoolifyProject: "client", CoolifyGit: "c/shop main abc"},
	}, ""))
	must(st.SyncTargets(ctx, "vps2", []store.Target{
		{ID: "vps2/container:blog", Kind: "container", Name: "blog", Source: "image:blog", CoolifyProject: "perso", CoolifyGit: "me/blog main abc"},
	}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-shop", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-9"}}))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-blog", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5"}, []store.PkgVuln{{VulnID: "GHSA-shop", Fixed: "5.1"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "1"}, []store.PkgVuln{{VulnID: "GHSA-blog"}}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-9"}}))
	must(st.SetFleetRules(ctx, "client-a=project:client", ""))
	now := time.Date(2026, 12, 20, 9, 30, 0, 0, time.UTC)

	var all bytes.Buffer
	s, err := LoadFleet(ctx, st, now, time.Time{})
	must(err)
	s.Link, s.Version = "https://argonis.exemple.org/", "v1.2.3"
	must(WriteMarkdown(&all, s))
	out := all.String()
	for _, want := range []string{
		"# État de la flotte\n", "_2026-12-20 09:30 UTC · Argonis v1.2.3_", "**1 geste à faire, dont 1 urgent.**",
		"## Machines\n", "| vps1 | principal |", "## Dossiers\n", "| client-a | 1 | 1, dont **1 urgent** |", "| sans dossier | 1 | rien à faire |",
		"## À faire\n", "1. **Urgent** — ", "Cibles : shop\\|x (vps1).", "## En attente de l'éditeur\n\n1 faille sans correctif publié",
		"[Ouvrir dans Argonis](https://argonis.exemple.org/correctifs)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}

	var mine bytes.Buffer
	s, err = LoadFleet(store.WithFolder(ctx, "client-a"), st, now, time.Time{})
	must(err)
	s.Link = "https://argonis.exemple.org"
	must(WriteMarkdown(&mine, s))
	out = mine.String()
	if !strings.Contains(out, "# État de la flotte · dossier client-a") || strings.Contains(out, "vps2") || strings.Contains(out, "## Dossiers") ||
		!strings.Contains(out, "/correctifs?dossier=client-a)") || strings.Contains(out, "En attente") {
		t.Errorf("état du dossier :\n%s", out)
	}
}

// TestMarkdownTodo : une atténuation « contient » ses failles, et les lignes de suite restent
// dans leur item au-delà du neuvième (CommonMark : autant d'espaces que le marqueur).
func TestMarkdownTodo(t *testing.T) {
	var p store.ActionPlan
	for i := range 10 {
		a := store.Action{
			Kind: store.ActHost, Title: "geste", Relevant: 2, Command: "apt upgrade",
			Targets: []store.ActionTarget{{ID: "vps1/host", Name: "vps1", Node: "vps1"}},
		}
		if i == 9 {
			a.Kind, a.Title = store.ActMitigate, "Réduire l'exposition"
		}
		p.Actions = append(p.Actions, a)
	}
	var b bytes.Buffer
	if err := WriteMarkdown(&b, FleetState{Plan: p, At: time.Unix(0, 0)}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"9. geste — 2 failles corrigées\n   Cibles : vps1 (vps1).\n   `apt upgrade`\n",
		"10. Réduire l'exposition — 2 failles contenues\n    Cibles : vps1 (vps1).\n    `apt upgrade`\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
}

// « et 1 autre », pas « et 1 autres ».
func TestTargetsMore(t *testing.T) {
	var ts []store.ActionTarget
	for i := range 7 {
		ts = append(ts, store.ActionTarget{ID: strconv.Itoa(i), Node: "n"})
	}
	if s := targets(ts[:6]); !strings.HasSuffix(s, " et 1 autre") {
		t.Errorf("%q", s)
	}
	if s := targets(ts); !strings.HasSuffix(s, " et 2 autres") {
		t.Errorf("%q", s)
	}
}

// Pour un audit, l'état dit les décisions en vigueur (justification, auteur, date, échéance)
// et ce qui a disparu sur la période (QA du tour 8).
func TestMarkdownAudit(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pkg := func(name, version string) store.Pkg {
		return store.Pkg{Ecosystem: "npm", Name: name, Version: version, Location: "app/package-lock.json", Dep: "direct"}
	}
	pkgs := []store.Pkg{pkg("vite", "5"), pkg("qs", "6"), pkg("ms", "2"), pkg("debug", "2")}
	must(st.ReplacePackages(ctx, "image:shop", pkgs, ""))
	shop := store.Target{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:shop", CoolifyProject: "client", CoolifyGit: "c/shop main abc"}
	must(st.SyncTargets(ctx, "vps1", []store.Target{shop}, ""))
	for _, v := range []struct{ id, pkg, fixed string }{{"GHSA-fixe", "vite", "5.1"}, {"GHSA-acce", "qs", "6.1"}, {"GHSA-repo", "ms", "2.1"}, {"GHSA-gest", "debug", "2.1"}} {
		must(st.UpsertVuln(ctx, store.Vuln{ID: v.id, Severity: "HIGH", Score: 7.5}))
		must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: v.pkg, Version: map[string]string{"vite": "5", "qs": "6", "ms": "2", "debug": "2"}[v.pkg]}, []store.PkgVuln{{VulnID: v.id, Fixed: v.fixed}}))
	}
	must(st.RecordHistory(ctx))
	must(st.SetTriage(store.WithActor(ctx, store.ActorPassword, ""), shop.ID, "GHSA-acce", store.StatusAccepted, "réseau | isolé", time.Time{}))
	until := time.Now().AddDate(0, 1, 0)
	must(st.SetTriage(ctx, shop.ID, "GHSA-repo", store.StatusPostponed, "", until))
	must(st.ReplacePackages(ctx, "image:shop", []store.Pkg{pkg("vite", "5.1"), pkgs[1], pkgs[2], pkgs[3]}, ""))
	must(st.RecordHistory(ctx))

	// Une décision sur le geste entier qui corrige debug : ses failles gardent leur statut.
	plan, err := st.Actions(ctx, "", "")
	must(err)
	gi := slices.IndexFunc(plan.Actions, func(a store.Action) bool { return slices.Contains(a.Vulns, "GHSA-gest") })
	if gi < 0 {
		t.Fatalf("pas de geste pour debug : %+v", plan.Actions)
	}
	_, err = st.SetActionDecision(store.WithActor(ctx, store.ActorPassword, ""), plan.Actions[gi].ID, store.StatusAccepted, "refonte en cours", time.Time{})
	must(err)

	now := time.Now()
	s, err := LoadFleet(ctx, st, now, DefaultSince(now))
	must(err)
	var b bytes.Buffer
	must(WriteMarkdown(&b, s))
	out := b.String()
	today := now.Format("2006-01-02")
	for _, want := range []string{
		"**Risque accepté**\n\n- GHSA-acce sur shop (vps1) — « réseau \\| isolé » · décidé le " + today + " par mot de passe\n",
		"**Reportée**\n\n- GHSA-repo sur shop (vps1) · jusqu'au " + until.Format("2006-01-02") + ", décidé le " + today + "\n",
		"## Corrigé du " + DefaultSince(now).Format("2006-01-02") + " au " + today + "\n\n1 faille pertinente corrigée, dont 0 urgente ou exploitée.\n\n",
		"- " + today + " · GHSA-fixe sur shop : corrigée (vite 5 → 5.1)\n",
		"## Décisions\n\n**Sur des gestes entiers**\n\n- Risque accepté : " + md(plan.Actions[gi].Title) + " (1 faille) — « refonte en cours » · décidé le " + today + " par mot de passe\n\n**Risque accepté**",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
}

// L'export d'un constat que tait une décision sur son geste porte cette décision (relecture du
// tour 8 : un risque accepté sur un geste entier échappait à l'audit).
func TestExportGesteDecision(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:shop", []store.Pkg{{Ecosystem: "npm", Name: "debug", Version: "2", Location: "app/package-lock.json", Dep: "direct"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:shop", CoolifyGit: "c/shop main abc"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-gest", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "debug", Version: "2"}, []store.PkgVuln{{VulnID: "GHSA-gest", Fixed: "2.1"}}))
	plan, err := st.Actions(ctx, "", "")
	must(err)
	if len(plan.Actions) != 1 {
		t.Fatalf("plan : %+v", plan.Actions)
	}
	_, err = st.SetActionDecision(store.WithActor(ctx, store.ActorPassword, ""), plan.Actions[0].ID, store.StatusAccepted, "refonte en cours", time.Time{})
	must(err)
	found, err := st.FindingRefs(ctx, Filter(false))
	must(err)
	audit, err := LoadAudit(ctx, st, found)
	must(err)
	var buf bytes.Buffer
	must(Findings(&buf, FormatJSON, 0, found, audit))
	var rows []Row
	must(json.Unmarshal(buf.Bytes(), &rows))
	if len(rows) != 1 || rows[0].Status != "" && rows[0].Status != store.StatusOpen {
		t.Fatalf("le constat garde son statut : %+v", rows)
	}
	g := rows[0].ActionDecision
	if g == nil || g.Status != store.StatusAccepted || g.Note != "refonte en cours" || g.By != "mot de passe" || g.At == "" || g.Title != plan.Actions[0].Title {
		t.Errorf("décision du geste : %+v", g)
	}
}

// Une cible retirée ou un avis révisé n'est pas une correction : compté à part (relecture du
// tour 8).
func TestMarkdownFixedApart(t *testing.T) {
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.Local)
	s := FleetState{At: at, Since: at.AddDate(0, 0, -30), Fixed: []store.HistoryEvent{
		{At: at, Kind: store.EventGone, VulnID: "GHSA-a", TargetName: "ancien"},
		{At: at, Kind: store.EventWithdrawn, VulnID: "GHSA-b", TargetName: "app"},
		{At: at, Kind: store.EventGone, VulnID: "GHSA-c", TargetName: "ancien"},
	}}
	var b bytes.Buffer
	if err := WriteMarkdown(&b, s); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "Aucune faille pertinente corrigée sur la période.\n\nDisparues sans correction : 2 parties avec leur cible retirée, 1 écartée par un avis révisé.\n") || strings.Contains(out, "GHSA-a") {
		t.Errorf("disparitions comptées comme corrections :\n%s", out)
	}
}
