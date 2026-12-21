package store

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// osToday : la date à laquelle les tests jugent les fins de support (celle du repli embarqué) :
// les fixtures Debian 12 ou Ubuntu 22.04 ne doivent pas changer de sens avec le calendrier.
var osToday = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func TestMain(m *testing.M) {
	osNow = func() time.Time { return osToday }
	os.Exit(runCheckingCommands(m))
}

// La phase de chaque système, d'après le repli embarqué : Debian 12 est en LTS (suivie : rien),
// Debian 11 a fini sa LTS (ELTS payant encore), Ubuntu 20.04 n'a plus qu'ESM, une Ubuntu non LTS
// finie n'a rien, Alpine 3.20 est finie ; une branche inconnue ou un écosystème applicatif, rien.
func TestOSEndOf(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	ecos := []string{"Debian:12", "Debian:11", "Ubuntu:20.04:LTS", "Ubuntu:Pro:20.04:LTS", "Ubuntu:25.04", "Ubuntu:14.04", "Ubuntu:24.04", "Alpine:v3.20", "Alpine:v3.22", "Debian:14", "npm", "Debian:sid"}
	got, err := st.loadOSEnds(ctx, ecos, osToday)
	must(t, err)
	type want struct {
		phase, next string
		paid        bool
	}
	cases := map[string]*want{
		"Debian:12":            nil,
		"Debian:11":            {OSEnded, "13", true},
		"Ubuntu:20.04:LTS":     {OSPro, "26.04", false},
		"Ubuntu:Pro:20.04:LTS": {OSPro, "26.04", false},
		"Ubuntu:25.04":         {OSEnded, "26.04", false},
		"Ubuntu:14.04":         {OSEnded, "26.04", false},
		"Ubuntu:24.04":         nil,
		"Alpine:v3.20":         {OSEnded, "3.25", false},
		"Alpine:v3.22":         nil,
		"Debian:14":            nil,
		"npm":                  nil,
		"Debian:sid":           nil,
	}
	for eco, w := range cases {
		o := got[eco]
		if w == nil {
			if o != nil {
				t.Errorf("%s : suivi, aucune fin de support attendue : %+v", eco, o)
			}
			continue
		}
		if o == nil || o.Phase != w.phase || o.Next != w.next || o.Paid != w.paid || !o.Offline {
			t.Errorf("%s : %+v, attendu %+v (repli hors ligne)", eco, o, *w)
		}
	}
	if o := got["Debian:11"]; o == nil || o.Name() != "Debian 11" || dayMonthYear(o.EOL) != "31 août 2026" || o.Never() != true {
		t.Errorf("Debian 11 : %+v", o)
	}
	if got["Ubuntu:20.04:LTS"].Never() {
		t.Error("Ubuntu 20.04 sous ESM : ses failles peuvent encore être corrigées (Ubuntu Pro)")
	}
}

// Ce qu'endoflife.date a dit l'emporte sur le repli, branche par branche, et le dit lu en ligne.
func TestOSEndOnlinePrevails(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplaceEOL(ctx, map[string][]EOLCycle{eolDebian: {
		{Cycle: "12", EOL: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		{Cycle: "13", EOL: time.Date(2030, 6, 30, 0, 0, 0, 0, time.UTC), Extended: time.Date(2035, 6, 30, 0, 0, 0, 0, time.UTC)},
	}}))
	got, err := st.loadOSEnds(ctx, []string{"Debian:12", "Debian:11"}, osToday)
	must(t, err)
	if o := got["Debian:12"]; o == nil || o.Phase != OSEnded || o.Next != "13" || o.Offline || o.Paid {
		t.Errorf("Debian 12 d'après endoflife.date : %+v", o)
	}
	if o := got["Debian:11"]; o == nil || o.Phase != OSEnded || o.Offline {
		t.Errorf("Debian 11, du repli mais produit lu en ligne : %+v", o)
	}
	products, missing, err := st.DistroProducts(ctx)
	must(t, err)
	if len(products) != 0 || missing {
		t.Errorf("aucun paquet système dans l'inventaire : %v %v", products, missing)
	}
}

// osEOLFleet : un hôte et une instance Incus sous Debian 11, deux projets construits sur la même
// base Debian 11 (une faille corrigée, une sans correctif), une image d'éditeur sous Debian 11, et
// un hôte sous Debian 13 qui partage une faille sans correctif.
func osEOLFleet(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	dpkg := "var/lib/dpkg/status"
	old := func(src string, extra ...Pkg) {
		must(t, st.ReplacePackages(ctx, src, append([]Pkg{
			{Ecosystem: "Debian:11", Name: "openssl", Version: "1.1.1w-0+deb11u1", Location: dpkg},
			{Ecosystem: "Debian:11", Name: "libxml2", Version: "2.9.10+dfsg-6.7+deb11u4", Location: dpkg},
		}, extra...), ""))
	}
	old("host:vieux", Pkg{Ecosystem: "Debian:11", Name: "linux", Version: "5.10.237-1", Location: dpkg})
	old("host:web1")
	old("image:boutique")
	old("image:blog")
	old("image:pg")
	must(t, st.ReplacePackages(ctx, "host:neuf", []Pkg{{Ecosystem: "Debian:13", Name: "libxml2", Version: "2.12.7+dfsg-1", Location: dpkg}}, ""))
	must(t, st.SyncTargets(ctx, "vieux", []Target{
		{ID: "vieux/host", Kind: "host", Name: "vieux", Source: "host:vieux", KernelPkgs: []string{"linux 5.10.237-1"}},
		{ID: "vieux.web1/host", Kind: "host", Name: "web1", Source: "host:web1", Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "web1"}},
		{ID: "vieux/container:boutique", Kind: "container", Name: "boutique-app", Image: "boutique:main", Source: "image:boutique", CoolifyName: "boutique", CoolifyProject: "boutique", CoolifyGit: "moi/boutique main"},
		{ID: "vieux/container:blog", Kind: "container", Name: "blog-app", Image: "blog:main", Source: "image:blog", CoolifyName: "blog", CoolifyProject: "blog", CoolifyGit: "moi/blog main"},
		{ID: "vieux/container:pg", Kind: "container", Name: "pg", Image: "postgres:13-bullseye", Source: "image:pg"},
	}, ""))
	must(t, st.SyncTargets(ctx, "neuf", []Target{{ID: "neuf/host", Kind: "host", Name: "neuf", Source: "host:neuf"}}, ""))
	for _, v := range []string{"DEBIAN-SSL", "DEBIAN-XML", "DEBIAN-XML2", "DEBIAN-K1"} {
		must(t, st.UpsertVuln(ctx, Vuln{ID: v, Severity: "HIGH", Score: 7.5}))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:11", "openssl", "1.1.1w-0+deb11u1"}, []PkgVuln{{VulnID: "DEBIAN-SSL", Fixed: "1.1.1w-0+deb11u2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:11", "libxml2", "2.9.10+dfsg-6.7+deb11u4"}, []PkgVuln{{VulnID: "DEBIAN-XML"}, {VulnID: "DEBIAN-XML2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "libxml2", "2.12.7+dfsg-1"}, []PkgVuln{{VulnID: "DEBIAN-XML2"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:11", "linux", "5.10.237-1"}, []PkgVuln{{VulnID: "DEBIAN-K1"}}))
	return st
}

// Un seul geste pour Debian 11 : il nomme l'hôte, l'instance et les images, y fond la
// reconstruction commune des deux projets, et compte les failles qui y attendent pour rien.
func TestOSEndAction(t *testing.T) {
	ctx := context.Background()
	st := osEOLFleet(t)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if r := byKind(plan, ActRebuild); len(r) != 0 {
		t.Errorf("la reconstruction sur Debian 11 est fondue dans le geste du système : %+v", r)
	}
	g := byKind(plan, ActOSEnd)
	if len(g) != 1 {
		t.Fatalf("un geste de fin de support attendu : %+v", g)
	}
	a := g[0]
	if a.ID != "os_eol|debian:11" || a.Title != "Migrer Debian 11 vers Debian 13 sur 1 machine, 1 instance et 3 images (plus suivie par la sécurité depuis août 2026)" {
		t.Errorf("geste : %q %q", a.ID, a.Title)
	}
	oe := a.OS
	if oe == nil || !slices.Equal(oe.Machines, []string{"vieux"}) || !slices.Equal(oe.Instances, []string{"web1"}) ||
		!slices.Equal(oe.Images, []string{"blog", "boutique", "postgres"}) || oe.Waiting != 3 {
		t.Fatalf("système : %+v", oe)
	}
	if m := a.Merged(); len(m) != 3 || !strings.HasPrefix(m[0], "rebuild|base:") || !slices.Contains(m, "rebuild|vieux|git:moi/blog") {
		t.Errorf("reconstruction fondue retrouvable : %v", m)
	}
	if !slices.Equal(a.Projects, []string{"blog", "boutique"}) || a.Fixes != 1 || a.Urgent {
		t.Errorf("reconstructions fondues : projets %v, %d corrigée(s), urgent %v", a.Projects, a.Fixes, a.Urgent)
	}
	steps := strings.Join(a.Steps, "\n")
	for _, want := range []string{
		"Debian 11 n'est plus suivie par la sécurité de Debian, LTS comprise, depuis le 31 août 2026. 3 failles en attente sur ces cibles ne seront jamais corrigées par Debian.",
		"ELTS, par Freexian",
		"Sur vieux, web1 : passer à la version suivante, une à la fois jusqu'à Debian 13",
		"Prendre d'abord un instantané",
		"Images blog, boutique, postgres : les reconstruire sur une base suivie (FROM debian:13",
		"Date tirée du repli embarqué",
	} {
		if !strings.Contains(steps, want) {
			t.Errorf("étapes sans %q :\n%s", want, steps)
		}
	}
	// Une seule règle, celle du geste (« 3 failles … ne seront jamais corrigées ») : DEBIAN-XML2
	// attend aussi sur Debian 13, mais sur Debian 11 aucun correctif ne viendra (QA 7 : le résumé
	// disait 2, le geste 3).
	if plan.Waiting != 3 || plan.WaitingNever != oe.Waiting || !plan.WaitingNeverPaid {
		t.Errorf("en attente %d, dont jamais %d", plan.Waiting, plan.WaitingNever)
	}
	// Mais un correctif viendra pour elle sur Debian 13 : elle compte aussi parmi ce qu'Argonis
	// annoncera (l'Aperçu ne le déduit plus de Waiting − WaitingNever).
	if plan.WaitingFollowed != 1 {
		t.Errorf("en attente sur un système suivi : %d, attendu 1 (DEBIAN-XML2)", plan.WaitingFollowed)
	}
	if len(plan.Kernels) != 1 || plan.Kernels[0].State != KernelWaiting || plan.Kernels[0].OSEnded != "Debian 11" {
		t.Errorf("noyau d'une machine en fin de support : %+v", plan.Kernels)
	}
	// Le geste du système apparaît dans le filtre par projet, et le constat dit « jamais ».
	if p, err := st.Actions(ctx, "boutique", ""); err != nil || len(byKind(p, ActOSEnd)) != 1 {
		t.Errorf("filtre par projet : %v %+v", err, p.Actions)
	}
	fs, err := st.Findings(ctx, FindingFilter{TargetID: "vieux/host"})
	must(t, err)
	for _, f := range fs {
		want := map[bool]string{true: "jamais : système en fin de support", false: "installable"}[f.Fixed == ""]
		if f.StageLabel() != want || f.Stage() == "" {
			t.Errorf("%s : %q, attendu %q", f.VulnID, f.StageLabel(), want)
		}
	}
}

// Ubuntu 20.04 après sa maintenance standard : migrer ou activer Ubuntu Pro, rien compté
// « jamais » ; une machine qui a déjà des paquets +esm n'a pas de geste.
func TestOSEndUbuntuPro(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:u1", []Pkg{{Ecosystem: "Ubuntu:20.04:LTS", Name: "sudo", Version: "1.8.31-1ubuntu1.5"}}, ""))
	must(t, st.ReplacePackages(ctx, "host:u2", []Pkg{
		{Ecosystem: "Ubuntu:20.04:LTS", Name: "sudo", Version: "1.8.31-1ubuntu1.5"},
		{Ecosystem: "Ubuntu:20.04:LTS", Name: "curl", Version: "7.68.0-1ubuntu2.25+esm1"},
	}, ""))
	must(t, st.SyncTargets(ctx, "u1", []Target{{ID: "u1/host", Kind: "host", Name: "u1", Source: "host:u1"}}, ""))
	must(t, st.SyncTargets(ctx, "u2", []Target{{ID: "u2/host", Kind: "host", Name: "u2", Source: "host:u2"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "UBUNTU-SUDO", Severity: "HIGH", Score: 7.8}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Ubuntu:20.04:LTS", "sudo", "1.8.31-1ubuntu1.5"}, []PkgVuln{{VulnID: "UBUNTU-SUDO"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	g := byKind(plan, ActOSEnd)
	if len(g) != 1 || g[0].OS.Phase != OSPro || !slices.Equal(g[0].OS.Machines, []string{"u1"}) ||
		g[0].Title != "Migrer Ubuntu 20.04 vers Ubuntu 26.04 sur u1, ou activer Ubuntu Pro (maintenance standard finie depuis mai 2025)" {
		t.Fatalf("geste : %+v", g)
	}
	steps := strings.Join(g[0].Steps, "\n")
	if !strings.Contains(steps, "1 faille en attente sur cette cible ne sera corrigée qu'avec lui") || !strings.Contains(steps, "sudo pro attach") || strings.Contains(steps, "jamais") {
		t.Errorf("étapes : %s", steps)
	}
	if plan.WaitingNever != 0 {
		t.Errorf("sous ESM, rien n'attend « jamais » : %d", plan.WaitingNever)
	}
}

// Les produits à lire sur endoflife.date viennent des paquets système de l'inventaire.
func TestDistroProducts(t *testing.T) {
	ctx := context.Background()
	st := osEOLFleet(t)
	must(t, st.ReplacePackages(ctx, "image:alp", []Pkg{{Ecosystem: "Alpine:v3.18", Name: "musl", Version: "1.2.4-r2"}}, ""))
	products, missing, err := st.DistroProducts(ctx)
	must(t, err)
	if !slices.Equal(products, []string{eolAlpine, eolDebian}) || !missing {
		t.Errorf("produits : %v, manquant %v", products, missing)
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{{"3.9", "3.18", true}, {"3.18", "3.9", false}, {"11", "13", true}, {"20.04", "24.04", true}, {"24.04", "24.04", false}} {
		if versionLess(c.a, c.b) != c.less {
			t.Errorf("%s < %s : attendu %v", c.a, c.b, c.less)
		}
	}
}

// L'accord suit le nombre : « 1 faille en attente sur cette cible ne sera jamais corrigée ».
func TestOSEndStateAgreement(t *testing.T) {
	eol := time.Date(2026, 8, 31, 0, 0, 0, 0, time.UTC)
	one := &ActionOSEnd{OSEnd: &OSEnd{Distro: "Alpine", Version: "3.18", Phase: OSEnded, EOL: eol}, Machines: []string{"edge-1"}, Waiting: 1}
	if s := osEndState(one); !strings.Contains(s, "1 faille en attente sur cette cible ne sera jamais corrigée.") {
		t.Errorf("une faille, une cible : %q", s)
	}
	many := &ActionOSEnd{OSEnd: one.OSEnd, Machines: []string{"a", "b"}, Waiting: 2}
	if s := osEndState(many); !strings.Contains(s, "2 failles en attente sur ces cibles ne seront jamais corrigées.") {
		t.Errorf("deux failles, deux cibles : %q", s)
	}
	pro := &ActionOSEnd{OSEnd: &OSEnd{Distro: "Ubuntu", Version: "20.04", Phase: OSPro, EOL: eol, Extended: eol.AddDate(5, 0, 0)}, Images: []string{"web"}, Waiting: 1}
	if s := osEndState(pro); !strings.Contains(s, "1 faille en attente sur cette cible ne sera corrigée qu'avec lui.") {
		t.Errorf("Ubuntu Pro : %q", s)
	}
}

// klipper-lb (servicelb de k3s) sur une Alpine finie : k3s le redéploie, le reconstruire ne
// tiendrait pas. Pas de geste de migration pour lui : ses failles rejoignent le geste de k3s.
func TestOSEndSkipsBundled(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	apk := "lib/apk/db/installed"
	must(t, st.ReplacePackages(ctx, "image:klipper", []Pkg{{Ecosystem: "Alpine:v3.20", Name: "musl", Version: "1.2.5-r0", Location: apk}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "ALPINE-FIX", Severity: "HIGH", Score: 7.5}))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "ALPINE-WAIT", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Alpine:v3.20", "musl", "1.2.5-r0"}, []PkgVuln{{VulnID: "ALPINE-FIX", Fixed: "1.2.5-r1"}, {VulnID: "ALPINE-WAIT"}}))
	svclb := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerK3s, Release: "servicelb", Cluster: "prod", Namespace: "kube-system", Workload: "DaemonSet/svclb-traefik", Container: "lb-tcp-80"}
	host := Target{ID: "srv-a/host", Node: "srv-a", Kind: KindHost, Name: "srv-a", Source: "host:srv-a", Deploy: &report.Deploy{Cluster: "prod"}}
	must(t, st.SyncTargets(ctx, "srv-a", []Target{
		host,
		{ID: "srv-a/container:kube-system/svclb-traefik", Node: "srv-a", Kind: KindContainer, Name: "kube-system/svclb-traefik", Image: "rancher/klipper-lb:v0.4.13", Source: "image:klipper", Deploy: svclb},
	}, ""))
	must(t, st.ReplaceServices(ctx, host.ID, []report.Service{{Name: "k3s", Version: "1.33.1+k3s1", VersionFrom: "binary", State: "running", Exe: "/usr/local/bin/k3s"}}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		t.Logf("%s | %s", a.Kind, a.Title)
		if a.Kind == ActOSEnd {
			t.Errorf("geste de migration pour un composant de k3s : %q", a.Title)
		}
	}
	k3s := byKind(plan, ActService)
	if len(k3s) != 1 || !strings.Contains(k3s[0].Title, "corrige aussi servicelb (2 failles)") {
		t.Fatalf("geste de k3s : %+v", k3s)
	}
}

// G4 : un système fini pour lequel plus rien n'est publié n'a aucun paquet vulnérable. Le geste
// naît de l'inventaire : la machine, l'instance et l'image construite par vous y sont, sans
// faille ; l'image utilisée telle quelle n'y est que par ses failles (aucune ici).
func TestOSEndWithoutFindings(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	dpkg := "var/lib/dpkg/status"
	for _, src := range []string{"host:legacy", "host:vm1", "image:app", "image:pg"} {
		must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Debian:11", Name: "openssh", Version: "1:8.4p1-5+deb11u7", Location: dpkg}}, ""))
	}
	must(t, st.ReplacePackages(ctx, "host:neuf", []Pkg{{Ecosystem: "Debian:13", Name: "openssh", Version: "1:10.0p1-7", Location: dpkg}}, ""))
	must(t, st.SyncTargets(ctx, "legacy", []Target{
		{ID: "legacy/host", Kind: "host", Name: "legacy", Source: "host:legacy"},
		{ID: "legacy.vm1/host", Kind: "host", Name: "vm1", Source: "host:vm1", Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "vm1"}},
		{ID: "legacy/container:app", Kind: "container", Name: "app", Image: "app:main", Source: "image:app", CoolifyName: "app", CoolifyProject: "app", CoolifyGit: "moi/app main"},
		{ID: "legacy/container:pg", Kind: "container", Name: "pg", Image: "postgres:13-bullseye", Source: "image:pg"},
	}, ""))
	must(t, st.SyncTargets(ctx, "neuf", []Target{{ID: "neuf/host", Kind: "host", Name: "neuf", Source: "host:neuf"}}, ""))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	g := byKind(plan, ActOSEnd)
	if len(g) != 1 {
		t.Fatalf("un geste de fin de support attendu, sans aucune faille : %+v", plan.Actions)
	}
	a := g[0]
	oe := a.OS
	if !slices.Equal(oe.Machines, []string{"legacy"}) || !slices.Equal(oe.Instances, []string{"vm1"}) || !slices.Equal(oe.Images, []string{"app"}) || oe.Waiting != 0 {
		t.Errorf("cibles : %+v", oe)
	}
	if a.Urgent || a.Fixes != 0 || a.Relevant != 0 {
		t.Errorf("jamais urgent seul : %+v", a)
	}
	if a.Title != "Migrer Debian 11 vers Debian 13 sur 1 machine, 1 instance et 1 image (plus suivie par la sécurité depuis août 2026)" {
		t.Errorf("titre : %q", a.Title)
	}
	if !strings.Contains(a.Steps[0], "Ses nouvelles failles ne sont même plus publiées par Debian : n'en voir aucune en attente ne veut pas dire qu'il n'y en a pas.") {
		t.Errorf("état : %q", a.Steps[0])
	}
	if plan.WaitingNever != 0 {
		t.Errorf("aucune faille en attente : %d", plan.WaitingNever)
	}
	// La fiche de la machine, et seulement des cibles du geste.
	for id, want := range map[string]int{"legacy/host": 1, "legacy.vm1/host": 1, "legacy/container:app": 1, "legacy/container:pg": 0, "neuf/host": 0} {
		p, err := st.Actions(ctx, "", id)
		must(t, err)
		if n := len(byKind(p, ActOSEnd)); n != want {
			t.Errorf("%s : %d geste(s) de fin de support, attendu %d", id, n, want)
		}
	}
}

// QA 9 : une instance Incus seule en fin de support a son instantané et sa console, pris depuis
// l'hôte : « incus exec », jamais une commande à lancer dans l'instance comme sur l'hôte.
func TestOSEndGuestSnapshot(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	dpkg := "var/lib/dpkg/status"
	must(t, st.ReplacePackages(ctx, "host:old1", []Pkg{{Ecosystem: "Debian:11", Name: "openssh", Version: "1:8.4p1-5+deb11u7", Location: dpkg}}, ""))
	must(t, st.SyncTargets(ctx, "hv", []Target{
		{ID: "hv.old1/host", Kind: "host", Name: "old1", Source: "host:old1", Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "old1", IncusProject: "lab"}},
	}, ""))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	g := byKind(plan, ActOSEnd)
	if len(g) != 1 {
		t.Fatalf("un geste de fin de support attendu : %+v", plan.Actions)
	}
	a := g[0]
	steps := strings.Join(a.Steps, "\n")
	for _, want := range []string{
		"incus snapshot create --project lab old1 avant-debian-13",
		"puis migrer dans sa console, incus exec --project lab old1 -- bash",
		"y revenir : incus snapshot restore --project lab old1 avant-debian-13",
	} {
		if !strings.Contains(steps, want) {
			t.Errorf("étapes sans %q :\n%s", want, steps)
		}
	}
	if strings.Contains(steps, "Prendre d'abord un instantané de chaque instance") {
		t.Errorf("l'instantané est dit deux fois :\n%s", steps)
	}
	want := "incus snapshot show --project lab old1 avant-debian-13 >/dev/null 2>&1 || incus snapshot create --project lab old1 avant-debian-13 && incus exec --project lab old1 -- bash"
	if a.Command != want {
		t.Errorf("commande :\n%q\nattendu\n%q", a.Command, want)
	}
}

// Relecture : des instances de deux hôtes ont chacune leur étape, mais pas de commande commune,
// qu'aucun hôte ne pourrait lancer en entier ; deux instances d'un même hôte en ont une.
func TestOSEndGuestsOnTwoHosts(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	dpkg := "var/lib/dpkg/status"
	for _, src := range []string{"host:a1", "host:a2", "host:b1"} {
		must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Debian:11", Name: "openssh", Version: "1:8.4p1-5+deb11u7", Location: dpkg}}, ""))
	}
	guest := func(node, name string) Target {
		return Target{ID: node + "." + name + "/host", Kind: "host", Name: name, Source: "host:" + name, Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: name}}
	}
	must(t, st.SyncTargets(ctx, "hva", []Target{guest("hva", "a1"), guest("hva", "a2")}, ""))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if g := byKind(plan, ActOSEnd); len(g) != 1 || !strings.Contains(g[0].Command, "incus snapshot create a1") || !strings.Contains(g[0].Command, "incus snapshot create a2") {
		t.Fatalf("un hôte : une commande pour les deux instances : %+v", g)
	}
	// Chaque prise à part (« ; ») : sans groupement, « a1 || b1 && a2 || b2 » créerait le second
	// instantané après l'échec du premier.
	if c := byKind(plan, ActOSEnd)[0].Command; !strings.Contains(c, "incus snapshot create a1 avant-debian-13 ; incus snapshot show a2") {
		t.Errorf("prises séparées : %q", c)
	}
	must(t, st.SyncTargets(ctx, "hvb", []Target{guest("hvb", "b1")}, ""))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	g := byKind(plan, ActOSEnd)
	if len(g) != 1 || g[0].Command != "" {
		t.Fatalf("deux hôtes : pas de commande commune : %+v", g)
	}
	if steps := strings.Join(g[0].Steps, "\n"); !strings.Contains(steps, "b1, depuis son hôte : instantané d'abord") {
		t.Errorf("étape par instance :\n%s", steps)
	}
}
