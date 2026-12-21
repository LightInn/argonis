package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// findingsOf : les constats d'une faille, bruit compris.
func findingsOf(t *testing.T, st *store.Store, vuln string) map[string]store.Finding {
	t.Helper()
	fs, err := st.Findings(context.Background(), store.FindingFilter{VulnID: vuln, All: true, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.Finding{}
	for _, f := range fs {
		out[f.TargetName] = f
	}
	return out
}

// Issue 40 : la même faille du serveur de développement de vite, exploitée en vrai, sur trois
// images Node de production. Le rapport passe par le collecteur (commande du conteneur,
// scripts de l'image, chemin du lockfile) et l'ingestion jusqu'au constat.
func TestViteDevServerFromReport(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	start := &report.ImageStart{
		Entrypoint: []string{"docker-entrypoint.sh"}, Cmd: []string{"npm", "start"}, WorkDir: "/app",
		Scripts: map[string]string{"start": "strapi start", "develop": "strapi develop"},
	}
	vite := func(path string, dev bool) report.Inventory {
		return report.Inventory{Start: start, Packages: []report.Package{{
			Ecosystem: "npm", Name: "vite", Version: "5.4.21", Location: "app/node_modules/vite/package.json", Dep: "indirect", Path: path, DevOnly: dev,
		}}}
	}
	r := report.Report{
		NoHost: true, DockerOK: true,
		Containers: []report.Container{
			// Docker donne la commande entière.
			{Name: "api", Image: "registry.exemple.fr/api:1", ImageID: "sha256:a", State: "running", Own: true, Command: []string{"docker-entrypoint.sh", "npm", "start"}},
			// Un pod sans command : celle de l'image.
			{Name: "cms", Image: "registry.exemple.fr/cms:1", ImageID: "sha256:a", State: "running", Own: true},
			// Le même image lancée en développement.
			{Name: "cms-dev", Image: "registry.exemple.fr/cms:1", ImageID: "sha256:a", State: "running", Own: true, Args: []string{"npm", "run", "develop"}},
			// vite tiré seulement par vitest.
			{Name: "web", Image: "registry.exemple.fr/web:1", ImageID: "sha256:b", State: "running", Own: true, Command: []string{"node", "server.js"}},
			// Commande inconnue : rien n'est conclu.
			{Name: "old", Image: "registry.exemple.fr/old:1", ImageID: "sha256:c", State: "running", Own: true},
			// QA 11 : vite en devDependency, « npm run watch » → vite build --watch, rien de servi.
			{Name: "vite-build-watch", Image: "registry.exemple.fr/front:2", ImageID: "sha256:e", State: "running", Own: true},
			// QA 10 : vite en devDependency, lancé par « npm run dev », port publié.
			{
				Name: "vite-dev-lance", Image: "registry.exemple.fr/front:1", ImageID: "sha256:d", State: "running", Own: true,
				Command: []string{"docker-entrypoint.sh", "npm", "run", "dev"}, PublicPorts: []string{"0.0.0.0:5173->5173/tcp"},
			},
		},
		Images: map[string]report.Inventory{
			"sha256:a": vite("@strapi/strapi > @vitejs/plugin-react > vite", false),
			"sha256:b": vite("vitest > vite", true),
			"sha256:c": {Packages: vite("", false).Packages},
			"sha256:e": {
				Start:    &report.ImageStart{Cmd: []string{"npm", "run", "watch"}, WorkDir: "/app", Scripts: map[string]string{"watch": "vite build --watch"}},
				Packages: vite("", true).Packages,
			},
			"sha256:d": {
				Start:    &report.ImageStart{Cmd: []string{"npm", "run", "dev"}, WorkDir: "/app", Scripts: map[string]string{"dev": "vite --host 0.0.0.0"}},
				Packages: vite("", true).Packages,
			},
		},
	}
	if err := Apply(ctx, st, "prod", "primary", r); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertVuln(ctx, store.Vuln{
		ID: "GHSA-vite-rce", Severity: "CRITICAL", Score: 9.1, CVEs: []string{"CVE-2026-140097"},
		Summary: "Vite: Network-exposed development server permits remote code execution", Published: time.Now().Add(-90 * 24 * time.Hour),
	}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-140097"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "vite", Version: "5.4.21"}, []store.PkgVuln{{VulnID: "GHSA-vite-rce", Fixed: "5.4.22"}}))

	fs := findingsOf(t, st, "GHSA-vite-rce")
	for name, want := range map[string]struct{ level, code string }{
		"api":     {relevance.Unlikely, "dev_server_not_started"},
		"cms":     {relevance.Unlikely, "dev_server_not_started"},
		"cms-dev": {relevance.Relevant, "kev"},
		"web":     {relevance.Unlikely, "dev_only"},
		"old":     {relevance.Relevant, "kev"},
		// dev_only ne tient pas : le serveur de dev tourne.
		"vite-dev-lance": {relevance.Relevant, "dev_server_started"},
		// Une sous-commande connue qui ne sert rien : dev_only tient, et le dit.
		"vite-build-watch": {relevance.Unlikely, "dev_only"},
	} {
		f := fs[name]
		if f.Relevance != want.level || len(f.Reasons) == 0 || f.Reasons[0].Code != want.code {
			t.Errorf("%s : %s %+v, attendu %s %s", name, f.Relevance, f.Reasons, want.level, want.code)
		}
	}
	if got := fs["api"].Reasons[0].Text; got != "Pas de serveur de dev (strapi start), via @strapi/strapi > @vitejs/plugin-react > vite." {
		t.Errorf("raison : %s", got)
	}
	if got := fs["web"].Reasons[0].Text; got != "Dépendance de développement, via vitest > vite." {
		t.Errorf("raison : %s", got)
	}
	if f := fs["vite-build-watch"]; len(f.Reasons) < 2 || f.Reasons[1].Text != "Pas de serveur de dev (vite build --watch)." {
		t.Errorf("vite-build-watch : %+v", f.Reasons)
	}
	if fs["api"].Path != "@strapi/strapi > @vitejs/plugin-react > vite" {
		t.Errorf("chemin : %q", fs["api"].Path)
	}
}

// Issue 41 : sshd sous musl, KEV, sans correctif, sur une image Debian où seul
// openssh-client est installé ; puis la même faille sans aucun fait de contexte.
func TestSSHDMuslFromReport(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	deb := func(bin string) report.Package {
		return report.Package{Ecosystem: "Debian:13", Name: "openssh", Version: "1:10.0p1-7", PURL: "pkg:deb/debian/" + bin + "@1:10.0p1-7?arch=amd64&distro=debian-13", Location: "var/lib/dpkg/status"}
	}
	r := report.Report{
		NoHost: true, DockerOK: true,
		Containers: []report.Container{{Name: "app", Image: "registry.exemple.fr/app:1", ImageID: "sha256:a", State: "running", Own: true}},
		Images:     map[string]report.Inventory{"sha256:a": {Packages: []report.Package{deb("openssh-client")}}},
	}
	if err := Apply(ctx, st, "prod", "primary", r); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertVuln(ctx, store.Vuln{
		ID: "DEBIAN-CVE-2026-123158", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-123158"},
		Summary: "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, allows remote code execution.", Published: time.Now().Add(-60 * 24 * time.Hour),
	}))
	must(st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-123158"}, {CVE: "CVE-2026-777"}}))
	must(st.SaveEPSS(ctx, []string{"CVE-2026-123158", "CVE-2026-777"}, []intel.EPSS{{CVE: "CVE-2026-123158", Score: 0.9}, {CVE: "CVE-2026-777", Score: 0.9}}))
	must(st.UpsertVuln(ctx, store.Vuln{
		ID: "DEBIAN-CVE-2026-777", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-777"},
		Summary: "Heap overflow in ssh-keygen when reading a crafted key.", Published: time.Now().Add(-60 * 24 * time.Hour),
	}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:13", Name: "openssh", Version: "1:10.0p1-7"},
		[]store.PkgVuln{{VulnID: "DEBIAN-CVE-2026-123158"}, {VulnID: "DEBIAN-CVE-2026-777"}}))

	f := findingsOf(t, st, "DEBIAN-CVE-2026-123158")["app"]
	codes := []string{}
	for _, r := range f.Reasons {
		codes = append(codes, r.Code)
	}
	if f.Relevance != relevance.Unused || len(codes) < 2 || codes[0] != "other_libc" || codes[1] != "surface_not_installed" {
		t.Errorf("sshd musl : %s %v", f.Relevance, codes)
	}
	// Une faille du client, exploitée, sans correctif ni fait de la cible : haute, pas urgente.
	g := findingsOf(t, st, "DEBIAN-CVE-2026-777")["app"]
	if g.Relevance != relevance.Relevant || g.Priority != 69 || g.Level() != store.PriorityHigh {
		t.Errorf("client : %s priorité %d (%s) %+v", g.Relevance, g.Priority, g.Level(), g.Reasons)
	}
}
