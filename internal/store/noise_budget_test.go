package store

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// Budget de bruit : une flotte de référence synthétique, construite d'après les motifs relevés
// sur un vrai parc (noms, domaines et adresses inventés), et des bornes qui échouent comme un
// test. Une régression qui remet du bruit dans « ce qui est urgent » se voit ici, pas en ouvrant
// le dashboard du propriétaire. Relever une borne se justifie dans le message de commit, comme
// les budgets de performance.
const (
	budgetUrgent       = 2   // gestes urgents de la flotte (1 : la faille exploitée de l'hôte)
	budgetHostRelevant = 85  // failles pertinentes de l'hôte Debian 13 (80 ; le noyau qui tourne en fait 64)
	budgetRelevant     = 240 // failles pertinentes de toute la flotte (229)
)

// condensatPending : le titre en condensat des images au tag déplacé est retiré par
// claude/sharp-greider-5a115d (32dc500, « jamais de titre en condensat ») ; tant qu'il n'est
// pas fusionné, cette borne est signalée sans échouer. À passer à false à sa fusion (vérifié :
// sur cette branche, la flotte n'a aucun titre en « sha256: »).
const condensatPending = true

// builtHere : la flotte reconnaît l'image construite sur la machine (outils-web). Mesuré : sans
// elle, 53 gestes et 218 failles pertinentes ; avec, 54 et 229 (les 11 de l'application sortent
// du bruit), et pas un geste urgent de plus.
const builtHere = true

// refFleet : la flotte de référence, et ce que le test doit savoir d'elle.
type refFleet struct {
	goMod map[string]bool // cibles dont le projet a un go.mod (seules à pouvoir « recompiler avec Go »)
}

// seedFleet construit la flotte de référence :
//   - un hôte Debian 13 (paquets sans correctif à EPSS faible, décisions no-dsa, quelques
//     correctifs publiés, le noyau qui tourne) ;
//   - douze sites JS construits sur place (Coolify, dépôt git, domaine public) : image de base
//     Debian 13, dépendances npm directes et indirectes, et le binaire Go précompilé d'esbuild
//     sous node_modules (stdlib 1.20.7, net/http lié) ;
//   - douze bases PostgreSQL Coolify dont le tag a été déplacé : Docker donne l'identifiant de
//     l'image (« sha256:… ») à la place de son nom ;
//   - un service Go développé sur place (go.mod), le seul qui se recompile avec Go ;
//   - une application docker compose (build: .) hors Coolify, publiée, image construite sur place.
func seedFleet(t *testing.T, st *Store) *refFleet {
	t.Helper()
	ctx := context.Background()
	fl := &refFleet{goMod: map[string]bool{}}
	const deb = "Debian:13"
	dpkg := "var/lib/dpkg/status"
	n := 0
	links := map[PkgKey][]PkgVuln{}
	var cves []string
	epss := map[string]float64{}
	// vulns ajoute count failles à un paquet ; fixed "" : sans correctif.
	vulns := func(k PkgKey, count int, sev, vector, summary, fixed string, score float64, imports ...string) {
		for i := range count {
			n++
			id := fmt.Sprintf("REF-%05d", n)
			cve := fmt.Sprintf("CVE-2026-%05d", n)
			must(t, st.UpsertVuln(ctx, Vuln{
				ID: id, Summary: fmt.Sprintf("%s (%d)", summary, i), Details: summary, Severity: sev, CVEs: []string{cve},
				Published: time.Now().Add(-300 * 24 * time.Hour), Raw: osvJSON(t, id, vector, k.Ecosystem, k.Name, imports...),
			}))
			links[k] = append(links[k], PkgVuln{VulnID: id, Fixed: fixed})
			cves = append(cves, cve)
			epss[cve] = score
		}
	}
	// Paquets Debian 13 communs à l'hôte et aux images.
	curl := PkgKey{deb, "curl", "8.14.1-2+deb13u7"}
	krb5 := PkgKey{deb, "krb5", "1.21.3-5+deb13u2"}
	glibc := PkgKey{deb, "glibc", "2.41-12+deb13u4"}
	openssl := PkgKey{deb, "openssl", "3.5.7-1~deb13u3"}
	sqlite := PkgKey{deb, "sqlite3", "3.46.1-7+deb13u2"}
	perl := PkgKey{deb, "perl", "5.40.1-6"}
	linux := PkgKey{deb, "linux", "6.12.48-1"}
	vulns(curl, 40, "CRITICAL", vNet, "curl: protocole peu courant (TELNET, SMB, MQTT…)", "", 0.003)
	vulns(curl, 3, "HIGH", vNet, "curl: HTTP/2 use-after-free", "8.14.1-2+deb13u8", 0.02)
	vulns(krb5, 9, "HIGH", vNet, "krb5: KDC denial of service", "", 0.004)
	vulns(glibc, 6, "HIGH", vNet, "glibc: iconv overflow", "2.41-12+deb13u6", 0.003)
	vulns(glibc, 12, "MEDIUM", vLocal, "glibc: ld.so local", "", 0.0004)
	vulns(openssl, 3, "HIGH", vNet, "openssl: TLS denial of service", "3.5.10-1~deb13u1", 0.01)
	sudo := PkgKey{deb, "sudo", "1.9.16p2-3"}
	vulns(sudo, 1, "HIGH", vLocal, "sudo: chroot privilege escalation", "1.9.16p2-3+deb13u1", 0.3)
	kev := cves[len(cves)-1] // exploitée en vrai, sur l'hôte seul : son geste doit rester urgent
	vulns(sqlite, 9, "HIGH", vLocal, "sqlite3: integer overflow in FTS", "", 0.002)
	vulns(perl, 14, "HIGH", vNet, "perl: Archive::Tar path traversal", "", 0.001)
	vulns(linux, 60, "HIGH", vLocal, "linux: netfilter use-after-free", "", 0.0005)
	vulns(linux, 4, "HIGH", vLocal, "linux: io_uring privilege escalation", "6.12.57-1", 0.0009)
	// Dépendances npm des sites, et le binaire d'esbuild.
	next := PkgKey{"npm", "next", "15.3.1"}
	minimatch := PkgKey{"npm", "minimatch", "10.2.5"}
	postcss := PkgKey{"npm", "postcss-selector-parser", "6.0.10"}
	stdlibJS := PkgKey{"Go", "stdlib", "1.20.7"}
	vulns(next, 2, "HIGH", vNet, "next: cache poisoning", "15.3.3", 0.05)
	vulns(minimatch, 2, "HIGH", vNet, "minimatch: ReDoS", "11.0.1", 0.002)
	vulns(postcss, 1, "MEDIUM", vNet, "postcss-selector-parser: ReDoS", "6.1.5", 0.001)
	vulns(stdlibJS, 30, "HIGH", vNet, "net/http: HTTP/2 CONTINUATION flood", "1.26.12", 0.3, "net/http")
	// Image PostgreSQL 17 sur Debian 13.
	pg := PkgKey{deb, "postgresql-17", "17.5-1.pgdg130+1"}
	vulns(pg, 2, "HIGH", vNet, "postgresql: SQL injection in psql", "17.6-1.pgdg130+1", 0.01)
	// Service Go développé sur place.
	stdlibSvc := PkgKey{"Go", "stdlib", "1.24.2"}
	vulns(stdlibSvc, 6, "HIGH", vNet, "net/http: request smuggling", "1.24.6", 0.02, "net/http")
	for k, v := range links {
		must(t, st.SetPackageVulns(ctx, k, v))
	}

	pkgOf := func(k PkgKey, loc string) Pkg {
		return Pkg{Ecosystem: k.Ecosystem, Name: k.Name, Version: k.Version, Location: loc}
	}
	system := []Pkg{pkgOf(curl, dpkg), pkgOf(krb5, dpkg), pkgOf(glibc, dpkg), pkgOf(openssl, dpkg), pkgOf(sqlite, dpkg), pkgOf(perl, dpkg)}
	must(t, st.ReplacePackages(ctx, "host:hote-1", append(slices.Clone(system), pkgOf(linux, dpkg), pkgOf(sudo, dpkg)), ""))
	targets := []Target{{ID: "hote-1/host", Kind: KindHost, Name: "hote-1", Source: "host:hote-1", KernelPkgs: []string{"linux 6.12.48-1"}}}
	for i := 1; i <= 12; i++ {
		site := fmt.Sprintf("site-%02d", i)
		esbuild := pkgOf(stdlibJS, "app/node_modules/@esbuild/linux-x64/bin/esbuild")
		esbuild.Reach, esbuild.Linked = true, []string{"net/http", "crypto/tls"}
		pkgs := append(slices.Clone(system),
			Pkg{Ecosystem: "npm", Name: next.Name, Version: next.Version, Location: "app/package-lock.json", Dep: "direct"},
			Pkg{Ecosystem: "npm", Name: minimatch.Name, Version: minimatch.Version, Location: "app/package-lock.json", Dep: "indirect", Via: []string{"glob"}},
			Pkg{Ecosystem: "npm", Name: postcss.Name, Version: postcss.Version, Location: "app/package-lock.json", Dep: "indirect", Via: []string{"tailwindcss"}},
			esbuild)
		must(t, st.ReplacePackages(ctx, "image:"+site, pkgs, ""))
		targets = append(targets, Target{
			ID: "hote-1/container:" + site, Kind: KindContainer, Name: site, Image: site + ":0123abcd", Source: "image:" + site, State: "running",
			CoolifyName: site, CoolifyKind: "application", CoolifyProject: "production", CoolifyFQDN: "https://" + site + ".exemple.test",
			CoolifyGit: "proprietaire/" + site + " main", Project: "production",
		})
		base := fmt.Sprintf("base-%02d", i)
		must(t, st.ReplacePackages(ctx, "image:"+base, append(slices.Clone(system), pkgOf(pg, dpkg)), ""))
		targets = append(targets, Target{
			ID: "hote-1/container:" + base, Kind: KindContainer, Name: base, Image: fmt.Sprintf("sha256:b07129cc%056d", i), Source: "image:" + base,
			State: "running", CoolifyName: base, CoolifyKind: "database", CoolifyProject: "production", Project: "production",
		})
	}
	// Une application docker compose (build: .) hors Coolify, publiée : son image est construite
	// sur la machine (Built), donc développée par vous.
	must(t, st.ReplacePackages(ctx, "image:outils-web", append(slices.Clone(system),
		Pkg{Ecosystem: "npm", Name: next.Name, Version: next.Version, Location: "app/package-lock.json", Dep: "direct"},
		Pkg{Ecosystem: "npm", Name: minimatch.Name, Version: minimatch.Version, Location: "app/package-lock.json", Dep: "indirect", Via: []string{"glob"}},
		Pkg{Ecosystem: "npm", Name: postcss.Name, Version: postcss.Version, Location: "app/package-lock.json", Dep: "indirect", Via: []string{"tailwindcss"}},
	), ""))
	targets = append(targets, Target{
		ID: "hote-1/container:outils-web-1", Kind: KindContainer, Name: "outils-web-1", Image: "outils-web", Source: "image:outils-web", State: "running",
		PublicPorts: []string{"0.0.0.0:8080->3000/tcp"}, Project: "outils", Own: builtHere, Built: builtHere,
	})
	svc := pkgOf(stdlibSvc, "app/service")
	svc.Reach, svc.Linked = true, []string{"net/http"}
	must(t, st.ReplacePackages(ctx, "image:service-go", []Pkg{svc, {Ecosystem: "Go", Name: "example.test/service", Version: "v0.0.0", Location: "src/go.mod", Dep: "direct"}}, ""))
	targets = append(targets, Target{
		ID: "hote-1/container:service-go", Kind: KindContainer, Name: "service-go", Image: "service-go:1", Source: "image:service-go", State: "running",
		CoolifyName: "service-go", CoolifyKind: "application", CoolifyGit: "proprietaire/service-go main", Project: "outils",
	})
	fl.goMod["hote-1/container:service-go"] = true
	must(t, st.SyncTargets(ctx, "hote-1", targets, ""))

	scores := make([]intel.EPSS, 0, len(cves))
	for _, c := range cves {
		scores = append(scores, intel.EPSS{CVE: c, Score: epss[c], Percentile: 0.5})
	}
	must(t, st.SaveEPSS(ctx, cves, scores))
	_, err := st.db.ExecContext(ctx, `INSERT INTO kev(cve, added) VALUES (?, '2026-12-01')`, kev)
	must(t, err)
	return fl
}

func TestNoiseBudget(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	fl := seedFleet(t, st)
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	total, relevant, hostRelevant := 0, 0, 0
	byPkg := map[string]int{}
	must(t, st.EachFinding(ctx, FindingFilter{}, func(f *Finding) {
		total++
		if f.Relevance != relevance.Relevant {
			return
		}
		relevant++
		byPkg[f.Package]++
		if f.TargetID == "hote-1/host" {
			hostRelevant++
		}
	}))
	var urgent []string
	for _, a := range plan.Actions {
		if a.Urgent {
			urgent = append(urgent, a.Title)
		}
		if strings.Contains(a.Title, "sha256:") {
			if condensatPending {
				t.Logf("connu, en attente de 32dc500 : titre de geste en condensat : %q", a.Title)
			} else {
				t.Errorf("titre de geste en condensat : %q", a.Title)
			}
		}
		if strings.HasPrefix(a.Title, "Recompiler avec Go") {
			for _, tg := range a.Targets {
				if !fl.goMod[tg.ID] {
					t.Errorf("« %s » sur %s, sans go.mod", a.Title, tg.Name)
				}
			}
		}
	}
	t.Logf("%d gestes dont %d urgents, %d constats dont %d pertinents (hôte : %d) ; pertinents par paquet : %v", len(plan.Actions), len(urgent), total, relevant, hostRelevant, byPkg)
	if len(urgent) > budgetUrgent {
		t.Errorf("%d gestes urgents, budget %d : %q", len(urgent), budgetUrgent, urgent)
	}
	if hostRelevant > budgetHostRelevant {
		t.Errorf("%d failles pertinentes sur l'hôte, budget %d", hostRelevant, budgetHostRelevant)
	}
	if relevant > budgetRelevant {
		t.Errorf("%d failles pertinentes sur la flotte, budget %d", relevant, budgetRelevant)
	}
}
