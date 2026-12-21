package export

import (
	"bytes"
	"context"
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
	pkgs := []store.Pkg{pkg("vite", "5"), pkg("qs", "6"), pkg("ms", "2")}
	must(st.ReplacePackages(ctx, "image:shop", pkgs, ""))
	shop := store.Target{ID: "vps1/container:shop", Kind: "container", Name: "shop", Source: "image:shop", CoolifyProject: "client", CoolifyGit: "c/shop main abc"}
	must(st.SyncTargets(ctx, "vps1", []store.Target{shop}, ""))
	for _, v := range []struct{ id, pkg, fixed string }{{"GHSA-fixe", "vite", "5.1"}, {"GHSA-acce", "qs", "6.1"}, {"GHSA-repo", "ms", "2.1"}} {
		must(st.UpsertVuln(ctx, store.Vuln{ID: v.id, Severity: "HIGH", Score: 7.5}))
		must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: v.pkg, Version: map[string]string{"vite": "5", "qs": "6", "ms": "2"}[v.pkg]}, []store.PkgVuln{{VulnID: v.id, Fixed: v.fixed}}))
	}
	must(st.RecordHistory(ctx))
	must(st.SetTriage(store.WithActor(ctx, store.ActorPassword, ""), shop.ID, "GHSA-acce", store.StatusAccepted, "réseau | isolé", time.Time{}))
	until := time.Now().AddDate(0, 1, 0)
	must(st.SetTriage(ctx, shop.ID, "GHSA-repo", store.StatusPostponed, "", until))
	must(st.ReplacePackages(ctx, "image:shop", []store.Pkg{pkg("vite", "5.1"), pkgs[1], pkgs[2]}, ""))
	must(st.RecordHistory(ctx))

	now := time.Now()
	s, err := LoadFleet(ctx, st, now, DefaultSince(now))
	must(err)
	var b bytes.Buffer
	must(WriteMarkdown(&b, s))
	out := b.String()
	today := now.Format("2006-01-02")
	for _, want := range []string{
		"## Décisions\n\n**Risque accepté**\n\n- GHSA-acce sur shop (vps1) — « réseau \\| isolé » · décidé le " + today + " par mot de passe\n",
		"**Reportée**\n\n- GHSA-repo sur shop (vps1) · jusqu'au " + until.Format("2006-01-02") + ", décidé le " + today + "\n",
		"## Corrigé du " + DefaultSince(now).Format("2006-01-02") + " au " + today + "\n\n1 faille pertinente disparue, dont 0 urgente ou exploitée.\n\n",
		"- " + today + " · GHSA-fixe sur shop : corrigée (vite 5 → 5.1)\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q absent :\n%s", want, out)
		}
	}
}
