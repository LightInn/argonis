package relevance

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func reasonCodes(r Result) []string {
	var out []string
	for _, x := range r.Reasons {
		out = append(out, x.Code)
	}
	return out
}

func has(r Result, code string) bool {
	for _, x := range r.Reasons {
		if x.Code == code {
			return true
		}
	}
	return false
}

func TestAssess(t *testing.T) {
	old := time.Now().Add(-365 * 24 * time.Hour)
	osBase := Input{Ecosystem: "Debian:12", Container: true, EPSSKnown: true, EPSS: 0.05, Published: old}
	with := func(f func(*Input)) Input { in := osBase; f(&in); return in }

	cases := []struct {
		name string
		in   Input
		want string
		code string // raison attendue
	}{
		{"curl FTP : fonctionnalité annexe", with(func(i *Input) { i.Package, i.Summary = "curl", "FTP-KRB bad message verification" }), Unlikely, "minor_feature"},
		{"curl HTTP/2 : cœur de la bibliothèque", with(func(i *Input) { i.Package, i.Summary = "curl", "HTTP/2 stream reset use-after-free" }), Relevant, ""},
		{"curl option --netrc mais touche HTTP", with(func(i *Input) { i.Package, i.Summary = "curl", "--netrc password sent over HTTP redirect" }), Relevant, ""},
		{"perl dans une image", with(func(i *Input) { i.Package = "perl" }), Unlikely, "system_tool"},
		{"perl sur l'hôte : on ne présume rien", with(func(i *Input) { i.Package = "perl"; i.Container = false }), Relevant, ""},
		{"noyau dans un conteneur", with(func(i *Input) { i.Package = "linux" }), Unused, "kernel_in_container"},
		{"noyau dans un conteneur, même exploité ailleurs", with(func(i *Input) { i.Package = "linux"; i.KEV = true }), Unused, "kernel_in_container"},
		{"noyau sur l'hôte", with(func(i *Input) { i.Package = "linux"; i.Container = false }), Relevant, ""},
		{"faille locale dans un conteneur", with(func(i *Input) { i.Package = "openssl"; i.Vuln.AV = "L"; i.EPSS = 0.5 }), Unlikely, "local_only"},
		{"faille locale sur l'hôte", with(func(i *Input) { i.Package = "sudo"; i.Container = false; i.Vuln.AV = "L" }), Relevant, ""},
		{"EPSS très faible, bibliothèque système", with(func(i *Input) { i.Package = "libxml2"; i.EPSS = 0.0004 }), Unlikely, "low_epss"},
		{"EPSS faible mais faille récente : pas fiable", with(func(i *Input) {
			i.Package = "libxml2"
			i.EPSS = 0.0004
			i.Published = time.Now().Add(-3 * 24 * time.Hour)
		}), Relevant, ""},
		{"EPSS inconnu : on ne présume rien", with(func(i *Input) { i.Package = "libxml2"; i.EPSSKnown = false }), Relevant, ""},
		{"KEV l'emporte sur toute hypothèse", with(func(i *Input) { i.Package = "perl"; i.KEV = true }), Relevant, "kev"},
		{"installé explicitement par le Dockerfile", with(func(i *Input) {
			i.Package = "perl"
			i.Facts.LayerCmd = "/bin/sh -c apt-get update && apt-get install -y --no-install-recommends perl ca-certificates"
		}), Relevant, "explicit_install"},
		{"commande de couche sans installation", with(func(i *Input) { i.Package = "perl"; i.Facts.LayerCmd = "/bin/sh -c echo perl" }), Unlikely, "system_tool"},
		{"dépendance de dev", Input{Ecosystem: "npm", Package: "jest", Facts: PkgFacts{DevOnly: true}}, Unlikely, "dev_only"},
		{"dépendance de prod", Input{Ecosystem: "npm", Package: "express", Exposed: true}, Relevant, "exposed"},
		{"npm interne à l'image Node", Input{Ecosystem: "npm", Package: "tar", Locations: []string{"usr/local/lib/node_modules/npm/node_modules/tar/package.json"}}, Unlikely, "tooling_location"},
		{"un exemplaire hors outil garde la faille pertinente", Input{Ecosystem: "npm", Package: "tar", Locations: []string{"usr/local/lib/node_modules/npm/node_modules/tar/package.json", "app/package-lock.json"}}, Relevant, ""},
		{"Go : package vulnérable non lié", Input{
			Ecosystem: "Go", Package: "stdlib", Vuln: Features{Imports: map[string][]string{"stdlib": {"archive/tar"}}},
			Facts: PkgFacts{Reach: true, Linked: []string{"net/http"}},
		}, Unused, "go_not_linked"},
		{"Go : package vulnérable lié", Input{
			Ecosystem: "Go", Package: "stdlib", Vuln: Features{Imports: map[string][]string{"stdlib": {"net/http"}}},
			Facts: PkgFacts{Reach: true, Linked: []string{"net/http"}},
		}, Relevant, "go_linked"},
		{"Go : binaire d'esbuild sous node_modules, lié et exposé", Input{
			Ecosystem: "Go", Package: "stdlib", Exposed: true, Vuln: Features{Imports: map[string][]string{"stdlib": {"net/http"}}},
			Facts:     PkgFacts{Reach: true, Linked: []string{"net/http"}},
			Locations: []string{"app/node_modules/@esbuild/linux-x64/bin/esbuild", "app/node_modules/.pnpm/esbuild@0.21.5/node_modules/esbuild/bin/esbuild"},
		}, Unlikely, "tooling_location"},
		{"Go : un exemplaire hors node_modules garde la faille", Input{
			Ecosystem: "Go", Package: "stdlib", Exposed: true,
			Locations: []string{"app/node_modules/@esbuild/linux-x64/bin/esbuild", "usr/local/bin/server"},
		}, Relevant, "exposed"},
		{"Go : démon livré par npm (cloudflared), pas un outil de build", Input{
			Ecosystem: "Go", Package: "stdlib", Exposed: true, Vuln: Features{Imports: map[string][]string{"stdlib": {"net/http"}}},
			Facts:     PkgFacts{Reach: true, Linked: []string{"net/http"}},
			Locations: []string{"app/node_modules/cloudflared/bin/cloudflared"},
		}, Relevant, "go_linked"},
		{"Go : ancien paquet par plateforme d'esbuild", Input{
			Ecosystem: "Go", Package: "stdlib", Exposed: true, Locations: []string{"app/node_modules/esbuild-linux-64/bin/esbuild"},
		}, Unlikely, "tooling_location"},
		{"npm sous node_modules : pas un binaire Go", Input{Ecosystem: "npm", Package: "esbuild", Exposed: true, Locations: []string{"app/node_modules/esbuild/package.json"}}, Relevant, "exposed"},
		{"Go : binaire non analysé", Input{Ecosystem: "Go", Package: "stdlib", Vuln: Features{Imports: map[string][]string{"stdlib": {"archive/tar"}}}}, Relevant, ""},
		{"Go : fiche sans imports", Input{Ecosystem: "Go", Package: "x", Facts: PkgFacts{Reach: true}}, Relevant, ""},
		{"Go : non lié mais KEV reste non utilisé (fait observé)", Input{
			Ecosystem: "Go", Package: "stdlib", KEV: true, Vuln: Features{Imports: map[string][]string{"stdlib": {"archive/tar"}}},
			Facts: PkgFacts{Reach: true, Linked: []string{"net/http"}},
		}, Unused, "go_not_linked"},
		{"Windows seulement", Input{Ecosystem: "npm", Package: "x", Summary: "Only affects Windows systems"}, Unused, "other_platform"},
		{"Windows et Linux", Input{Ecosystem: "npm", Package: "x", Summary: "Affects Windows and Linux systems"}, Relevant, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Assess(c.in)
			if r.Level != c.want {
				t.Fatalf("niveau %s (%v), attendu %s", r.Level, reasonCodes(r), c.want)
			}
			if c.code != "" && !has(r, c.code) {
				t.Errorf("raisons %v, attendu %q", reasonCodes(r), c.code)
			}
			if Noise(r.Level) && len(r.Reasons) == 0 {
				t.Error("bruit sans raison")
			}
			for _, x := range r.Reasons {
				if x.Text == "" || (x.Basis != Detected && x.Basis != Assumed) {
					t.Errorf("raison mal formée: %+v", x)
				}
			}
		})
	}
}

// Un paquet vu dans le binaire ne tombe jamais sur une simple hypothèse.
func TestLinkedBlocksAssumptions(t *testing.T) {
	in := Input{
		Ecosystem: "Go", Package: "stdlib", Container: true, EPSSKnown: true, EPSS: 0.0001, Published: time.Now().Add(-1000 * time.Hour),
		Vuln:  Features{Imports: map[string][]string{"stdlib": {"net/http"}}},
		Facts: PkgFacts{Reach: true, Linked: []string{"net/http"}},
	}
	if r := Assess(in); r.Level != Relevant {
		t.Errorf("niveau %s", r.Level)
	}
}

func TestParseFeatures(t *testing.T) {
	raw := `{"id":"GO-1","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}],
	 "affected":[{"package":{"name":"stdlib","ecosystem":"Go"},"ecosystem_specific":{"imports":[{"path":"net/http","symbols":["A"]},{"path":"net/http/cgi"}]}},
	 {"package":{"name":"golang.org/x/net","ecosystem":"Go"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
	  "ecosystem_specific":{"imports":[{"path":"golang.org/x/net/http2"}]}}]}`
	f := ParseFeatures(raw)
	if f.AV != "N" {
		t.Errorf("AV = %q : le vecteur le plus permissif doit l'emporter", f.AV)
	}
	if got := f.Imports["stdlib"]; len(got) != 2 || got[1] != "net/http/cgi" {
		t.Errorf("imports stdlib: %v", got)
	}
	if got := f.Imports["golang.org/x/net"]; len(got) != 1 {
		t.Errorf("imports x/net: %v", got)
	}
	if f := ParseFeatures("pas du json"); f.AV != "" || f.Imports != nil {
		t.Errorf("fiche illisible: %+v", f)
	}
}

func TestIsOS(t *testing.T) {
	for eco, want := range map[string]bool{"Debian:12": true, "Ubuntu:24.04:LTS": true, "Alpine:v3.20": true, "npm": false, "Go": false, "PyPI": false} {
		if IsOS(eco) != want {
			t.Errorf("IsOS(%s) = %v", eco, !want)
		}
	}
}

func TestThirdPartyIsNoiseUnlessExploited(t *testing.T) {
	base := Input{
		Ecosystem: "Alpine:v3.22", Package: "openssl", Version: "3.5.6-r0", Container: true, ThirdParty: true,
		Summary: "TLS handshake flaw", EPSSKnown: true, EPSS: 0.02,
	}
	r := Assess(base)
	if r.Level != Unlikely || r.Reasons[0].Code != "third_party" {
		t.Fatalf("logiciel tiers : %+v", r)
	}
	own := base
	own.ThirdParty = false
	if Assess(own).Level != Relevant {
		t.Fatalf("à vous : la faille doit rester pertinente")
	}
	kev := base
	kev.KEV = true
	if Assess(kev).Level != Relevant {
		t.Fatalf("une faille exploitée reste en avant même sur un logiciel tiers")
	}
	hot := base
	hot.EPSS = 0.4
	if Assess(hot).Level != Relevant {
		t.Fatalf("EPSS élevé : doit rester en avant")
	}
	// Une application Go vue dans le binaire n'est pas corrigeable non plus par vous.
	app := Input{Ecosystem: "npm", Package: "lodash", ThirdParty: true, Container: true}
	if Assess(app).Level != Unlikely {
		t.Fatalf("dépendance applicative d'un logiciel tiers : %+v", Assess(app))
	}
}

// Un conteneur arrêté n'exécute rien : même une faille exploitée en vrai y est inutilisée.
func TestStoppedContainer(t *testing.T) {
	for state, want := range map[string]bool{"exited": true, "dead": true, "created": true, "terminated": true, "running": false, "restarting": false, "paused": false, "waiting": false, "": false} {
		if Stopped(state) != want {
			t.Errorf("Stopped(%q) = %v", state, !want)
		}
	}
	r := Assess(Input{Ecosystem: "npm", Package: "express", Container: true, Stopped: true, KEV: true, Exposed: true})
	if r.Level != Unused || r.Reasons[0].Code != "stopped" || r.Reasons[0].Basis != Detected {
		t.Errorf("conteneur arrêté : %s %+v", r.Level, r.Reasons)
	}
}

// Un ancien noyau resté installé n'est pas celui qui tourne : ses failles ne comptent pas
// tant que la machine ne démarre pas dessus.
func TestNotBootedKernelIsUnused(t *testing.T) {
	in := Input{Ecosystem: "Ubuntu:24.04", Package: "linux", Version: "6.8.0-137.137", NotBooted: true, KEV: true}
	res := Assess(in)
	if res.Level != Unused {
		t.Fatalf("niveau %v, attendu unused", res.Level)
	}
	found := false
	for _, r := range res.Reasons {
		if r.Code == "kernel_not_booted" && r.Basis == Detected {
			found = true
		}
	}
	if !found {
		t.Fatalf("raison absente : %+v", res.Reasons)
	}
	in.NotBooted = false
	if Assess(in).Level == Unused {
		t.Fatal("le noyau en cours ne doit pas être écarté")
	}
}

// Une faille que Debian classe « sans importance » pour son paquet (glibc CVE-2019-1010022,
// jamais corrigée) n'est pas « à traiter » : elle est rangée avec sa raison, sauf exploitée en vrai.
func TestDistroUnimportant(t *testing.T) {
	raw := `{"affected":[
		{"package":{"name":"glibc","ecosystem":"Debian:12"},"ecosystem_specific":{"urgency":"unimportant"}},
		{"package":{"name":"glibc","ecosystem":"Debian:13"},"ecosystem_specific":{"urgency":"unimportant"}},
		{"package":{"name":"glibc","ecosystem":"Debian:14"},"ecosystem_specific":{"urgency":"not yet assigned"}}]}`
	f := ParseFeatures(raw)
	if len(f.Minor) != 2 || f.Minor[0] != "Debian:12" || f.Minor[1] != "Debian:13" {
		t.Fatalf("Minor = %v", f.Minor)
	}
	in := Input{Ecosystem: "Debian:13", Package: "glibc", Vuln: f}
	if r := Assess(in); r.Level != Unlikely || r.Reasons[0].Code != "distro_unimportant" || r.Reasons[0].Basis != Detected {
		t.Errorf("hôte Debian 13 : %+v", r)
	}
	in.Ecosystem = "Debian:14"
	if r := Assess(in); r.Level != Relevant {
		t.Errorf("Debian 14 n'a pas tranché : %+v", r)
	}
	in.Ecosystem, in.KEV = "Debian:13", true
	if r := Assess(in); r.Level != Relevant {
		t.Errorf("exploitée en vrai : %+v", r)
	}
}

// Texte réel de DEBIAN-CVE-2022-36648 (qemu, périphérique rocker, CVSS 10 sans résumé),
// classée pertinente sur un vrai hôte Debian 13 où seul qemu-utils est installé.
const rocker = "The hardware emulation in the of_dpa_cmd_add_l2_flood of rocker device model in QEMU, as used in 7.0.0 and earlier, allows remote attackers to crash the host qemu and potentially execute code on the host via execute a malformed program in the guest OS. Note: This has been disputed by multiple third parties as not a valid vulnerability due to the rocker device not falling within the virtualization use case."

// Règles propres à l'hôte : faille sans correctif et peu probable, faille contestée,
// fonctionnalité annexe, partie vulnérable non installée.
func TestAssessHost(t *testing.T) {
	old := time.Now().Add(-365 * 24 * time.Hour)
	host := Input{Ecosystem: "Debian:13", Package: "binutils", EPSSKnown: true, EPSS: 0.002, Published: old}
	with := func(f func(*Input)) Input { in := host; f(&in); return in }
	cases := []struct {
		name string
		in   Input
		want string
		code string
	}{
		{"sans correctif, EPSS 0,2 % : en attente", host, Unlikely, "no_fix_low_epss"},
		{"noyau qui tourne sans correctif : reste à examiner", with(func(i *Input) { i.Package = "linux" }), Relevant, ""},
		{"noyau signé qui tourne", with(func(i *Input) { i.Package = "linux-signed-amd64" }), Relevant, ""},
		{"ancien noyau non démarré", with(func(i *Input) { i.Package, i.NotBooted = "linux", true }), Unused, "kernel_not_booted"},
		{"openssh sans correctif, services non relevés : démon possible", with(func(i *Input) {
			i.Package, i.Details = "openssh", "sshd allows remote attackers to cause a denial of service."
		}), Relevant, ""},
		{"postgresql-17 sans correctif, services non relevés", with(func(i *Input) { i.Package = "postgresql-17" }), Relevant, ""},
		{"openssh, services relevés, n'écoute pas", with(func(i *Input) { i.Package, i.ServicesKnown = "openssh", true }), Unlikely, "no_fix_low_epss"},
		{"openssh, services relevés, écoute", with(func(i *Input) { i.Package, i.ServicesKnown, i.Listening = "openssh", true, true }), Relevant, ""},
		{"correctif publié : un geste existe", with(func(i *Input) { i.Fixed = "2.44-3+deb13u1" }), Relevant, ""},
		{"exploitée en vrai (KEV)", with(func(i *Input) { i.KEV = true }), Relevant, "kev"},
		{"EPSS de 1 % ou plus", with(func(i *Input) { i.EPSS = 0.02 }), Relevant, ""},
		{"EPSS inconnu", with(func(i *Input) { i.EPSSKnown = false }), Relevant, ""},
		{"faille de moins de 30 jours", with(func(i *Input) { i.Published = time.Now().Add(-5 * 24 * time.Hour) }), Relevant, ""},
		{"date de publication inconnue", with(func(i *Input) { i.Published = time.Time{} }), Relevant, ""},
		{"cible exposée", with(func(i *Input) { i.Exposed = true }), Relevant, "exposed"},
		{"service qui écoute", with(func(i *Input) { i.ServicesKnown, i.Listening = true, true }), Relevant, ""},
		{"curl FTP sur l'hôte : fonctionnalité annexe", with(func(i *Input) {
			i.Package, i.Summary, i.Fixed, i.EPSS = "curl", "FTP-KRB bad message verification", "8.14.1-2+deb13u1", 0.3
		}), Unlikely, "minor_feature"},
		{"curl FTP mais KEV", with(func(i *Input) { i.Package, i.Summary, i.KEV = "curl", "FTP-KRB bad message verification", true }), Relevant, "kev"},
		{"faille contestée (DEBIAN-CVE-2022-36648)", with(func(i *Input) { i.Package, i.Details, i.EPSS, i.Fixed = "qemu", rocker, 0.5, "1:10.1.0+ds-6" }), Unlikely, "disputed"},
		{"« ** DISPUTED ** »", with(func(i *Input) { i.Details, i.EPSS = "** DISPUTED ** Integer overflow in foo.", 0.5 }), Unlikely, "disputed"},
		{"contestée mais KEV", with(func(i *Input) { i.Details, i.KEV = "** DISPUTED ** Integer overflow in foo.", true }), Relevant, "kev"},
		{"seul qemu-utils installé : l'émulateur n'y est pas", with(func(i *Input) {
			i.Package, i.Details, i.Facts.Binaries = "qemu", rocker, []string{"qemu-utils"}
		}), Unused, "surface_not_installed"},
		{"qemu-system-x86 installé", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "qemu", "Heap overflow in the e1000e NIC emulation lets a guest escape.", 0.5, "1:10.1.0+ds-6"
			i.Facts.Binaries = []string{"qemu-utils", "qemu-system-x86"}
		}), Relevant, ""},
		{"qemu-img visé : qemu-utils concerné", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "qemu", "Out-of-bounds read in the qcow2 block driver when qemu-img opens a crafted disk image from a guest.", 0.5, "1:10.1.0+ds-6"
			i.Facts.Binaries = []string{"qemu-utils"}
		}), Relevant, ""},
		{"paquets binaires inconnus : rien n'est conclu", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "qemu", "Heap overflow in the e1000e NIC emulation lets a guest escape.", 0.5, "1:10.1.0+ds-6"
		}), Relevant, ""},
		{"sshd visé, client seul installé", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "openssh", "A race condition in sshd's signal handler allows unauthenticated remote code execution.", 0.5, "1:10.0p1-7"
			i.Facts.Binaries = []string{"openssh-client"}
		}), Unused, "surface_not_installed"},
		{"sshd visé, serveur installé", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "openssh", "A race condition in sshd's signal handler allows unauthenticated remote code execution.", 0.5, "1:10.0p1-7"
			i.Facts.Binaries = []string{"openssh-client", "openssh-server"}
		}), Relevant, ""},
		{"serveur PostgreSQL visé, libpq5 seul", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "postgresql-17", "An authenticated database user can execute arbitrary SQL as the bootstrap superuser.", 0.5, "17.6-1"
			i.Facts.Binaries = []string{"libpq5"}
		}), Unused, "surface_not_installed"},
		{"libpq visée, libpq5 installée", with(func(i *Input) {
			i.Package, i.Details, i.EPSS, i.Fixed = "postgresql-17", "Improper quoting in libpq functions allows SQL injection on the server.", 0.5, "17.6-1"
			i.Facts.Binaries = []string{"libpq5"}
		}), Relevant, ""},
		// Alpine livre mysqld dans le paquet binaire mariadb : les règles écrites pour Debian
		// ne s'appliquent pas ailleurs.
		{"Alpine : mariadb reste à examiner", Input{
			Ecosystem: "Alpine:v3.20", Package: "mariadb", Container: true, EPSSKnown: true, EPSS: 0.5, Fixed: "11.4.5-r0", Published: old,
			Details: "Vulnerability in the MariaDB Server: a crafted query crashes the server.", Facts: PkgFacts{Binaries: []string{"mariadb", "mariadb-common"}},
		}, Relevant, ""},
		{"Debian : seule la bibliothèque cliente de MariaDB", with(func(i *Input) {
			i.Package, i.EPSS, i.Fixed = "mariadb", 0.5, "1:11.8.3-0+deb13u1"
			i.Details, i.Facts.Binaries = "Vulnerability in the MariaDB Server: a crafted query crashes the server.", []string{"libmariadb3", "mariadb-common"}
		}), Unused, "surface_not_installed"},
		// Issue 41 : le programme visé n'est pas là, même exploité ailleurs ; rangé « probablement
		// hors d'atteinte » plutôt que « non utilisé » (installer le serveur le rendrait atteignable).
		{"partie absente mais KEV", with(func(i *Input) {
			i.Package, i.Details, i.KEV, i.Facts.Binaries = "openssh", "Remote code execution in sshd.", true, []string{"openssh-client"}
		}), Unlikely, "surface_not_installed"},
		// Sur l'hôte, un outil local reste une voie d'élévation de droits.
		{"sudo avec correctif reste pertinent", with(func(i *Input) { i.Package, i.Fixed, i.Vuln.AV = "sudo", "1.9.16p2-3", "L" }), Relevant, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Assess(c.in)
			if r.Level != c.want {
				t.Fatalf("niveau %s (%v), attendu %s", r.Level, reasonCodes(r), c.want)
			}
			if c.code != "" && !has(r, c.code) {
				t.Errorf("raisons %v, attendu %q", reasonCodes(r), c.code)
			}
			for _, x := range r.Reasons {
				if x.Text == "" || (x.Basis != Detected && x.Basis != Assumed) {
					t.Errorf("raison mal formée: %+v", x)
				}
			}
		})
	}
	r := Assess(with(func(i *Input) { i.Package, i.Details, i.Facts.Binaries = "qemu", rocker, []string{"qemu-utils"} }))
	if want := "Composant absent : l'émulateur (qemu-system) n'est pas installé ici."; r.Reasons[0].Text != want {
		t.Errorf("texte :\n%s\nattendu :\n%s", r.Reasons[0].Text, want)
	}
}

// Dans un conteneur, les règles d'avant ne changent pas : low_epss (pas no_fix_low_epss),
// et une faille corrigée y reste masquée par l'hypothèse d'EPSS faible.
func TestAssessContainerUnchanged(t *testing.T) {
	in := Input{Ecosystem: "Debian:13", Package: "libxml2", Container: true, EPSSKnown: true, EPSS: 0.002, Published: time.Now().Add(-365 * 24 * time.Hour), Fixed: "2.12.7+dfsg-3"}
	r := Assess(in)
	if r.Level != Unlikely || !has(r, "low_epss") || has(r, "no_fix_low_epss") {
		t.Errorf("conteneur : %s %v", r.Level, reasonCodes(r))
	}
	in.KEV = true
	if r := Assess(in); r.Level != Relevant {
		t.Errorf("conteneur KEV : %s %v", r.Level, reasonCodes(r))
	}
}

func TestDisputed(t *testing.T) {
	for text, want := range map[string]bool{
		rocker:               true,
		"** DISPUTED ** foo": true,
		"Overflow in foo. NOTE: the vendor disputes this because":                     true,
		"The maintainer's position is disputed by researchers.":                       false,
		"This issue was initially disputed by the vendor but later confirmed.":        false,
		"** DISPUTED ** Overflow. NOTE: this has since been confirmed by the vendor.": false,
		"A heap overflow in the parser.":                                              false,
		"Resolve disputes between peers in the protocol":                              false,
	} {
		if Disputed("", text) != want {
			t.Errorf("Disputed(%q) = %v", text, !want)
		}
	}
}

// Décisions du suivi de sécurité de Debian (no-dsa, ignored, postponed, end-of-life).
func TestAssessDistro(t *testing.T) {
	old := time.Now().Add(-365 * 24 * time.Hour)
	// EPSS de 5 % : seule la décision de Debian peut ranger la faille.
	host := Input{
		Ecosystem: "Debian:13", Package: "binutils", EPSSKnown: true, EPSS: 0.05, Published: old,
		Distro: Distro{Status: "ignored", Note: "Minor issue"},
	}
	with := func(f func(*Input)) Input { in := host; f(&in); return in }
	cases := []struct {
		name, want, code, text string
		in                     Input
	}{
		{"ignored", Unlikely, "distro_ignored", "Debian ne corrigera pas : impact mineur.", host},
		{"postponed", Unlikely, "distro_postponed", "Debian reporte le correctif : impact mineur.", with(func(i *Input) { i.Distro = Distro{"postponed", "Minor issue; will be fixed via point release"} })},
		{"no-dsa", Unlikely, "distro_nodsa", "Debian ne publiera pas d'avis : impact mineur.", with(func(i *Input) { i.Distro = Distro{"no-dsa", "Minor issue"} })},
		{"end-of-life", Unlikely, "distro_eol", "Debian ne suit plus ce paquet en sécurité.", with(func(i *Input) { i.Distro = Distro{"end-of-life", ""} })},
		{"correctif trop lourd (Ubuntu)", Unlikely, "distro_ignored", "Ubuntu ne corrigera pas : correctif trop lourd pour cette version.", with(func(i *Input) {
			i.Ecosystem, i.Distro = "Ubuntu:24.04", Distro{"ignored", "backport too intrusive"}
		})},
		{"raison inconnue citée", Unlikely, "distro_ignored", "Debian ne corrigera pas : « Thunderbird in Trixie uses the vendored rnp ».", with(func(i *Input) {
			i.Distro.Note = "Thunderbird in Trixie uses the vendored rnp"
		})},
		{"image utilisée telle quelle", Unlikely, "distro_ignored", "Debian ne corrigera pas : impact mineur.", with(func(i *Input) { i.Container, i.ThirdParty = true, true })},
		{"image utilisée telle quelle, exposée", Unlikely, "third_party", "", with(func(i *Input) { i.Container, i.ThirdParty, i.Exposed = true, true, true })},
		{"image utilisée telle quelle, serveur de l'image", Unlikely, "third_party", "", with(func(i *Input) { i.Container, i.ThirdParty, i.Package = true, true, "postgresql-17" })},
		{"exploitée en vrai (KEV)", Relevant, "kev", "", with(func(i *Input) { i.KEV = true })},
		{"correctif publié", Relevant, "", "", with(func(i *Input) { i.Fixed = "2.44-3+deb13u1" })},
		{"noyau qui tourne", Relevant, "", "", with(func(i *Input) { i.Package = "linux" })},
		{"ancien noyau", Unused, "kernel_not_booted", "", with(func(i *Input) { i.Package, i.NotBooted = "linux", true })},
		{"service qui écoute", Relevant, "", "", with(func(i *Input) { i.Listening = true })},
		{"démon possible, services non relevés", Relevant, "", "", with(func(i *Input) { i.Package = "openssh" })},
		{"démon, services relevés, n'écoute pas", Unlikely, "distro_ignored", "", with(func(i *Input) { i.Package, i.ServicesKnown = "openssh", true })},
		{"aucune décision", Relevant, "", "", with(func(i *Input) { i.Distro = Distro{} })},
		{"exploitation probable (EPSS 60 %)", Relevant, "epss_high", "", with(func(i *Input) { i.Package, i.Distro, i.EPSS = "curl", Distro{"no-dsa", "Minor issue"}, 0.6 })},
		{"EPSS juste sous 10 %", Unlikely, "distro_nodsa", "", with(func(i *Input) { i.Package, i.Distro, i.EPSS = "curl", Distro{"no-dsa", "Minor issue"}, 0.099 })},
		{"cible exposée", Relevant, "exposed", "", with(func(i *Input) { i.Exposed = true })},
		{"openssh-client seul : pas de démon", Unlikely, "distro_ignored", "", with(func(i *Input) { i.Package, i.Facts.Binaries = "openssh", []string{"openssh-client"} })},
		{"openssh-server installé", Relevant, "", "", with(func(i *Input) { i.Package, i.Facts.Binaries = "openssh", []string{"openssh-client", "openssh-server"} })},
		{"qemu-utils seul, sans correctif ni EPSS élevé", Unlikely, "no_fix_low_epss", "", with(func(i *Input) {
			i.Package, i.EPSS, i.Distro, i.Facts.Binaries = "qemu", 0.002, Distro{}, []string{"qemu-utils"}
		})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Assess(c.in)
			if r.Level != c.want || (c.code != "" && !has(r, c.code)) {
				t.Fatalf("%s %v, attendu %s %s", r.Level, reasonCodes(r), c.want, c.code)
			}
			if c.text != "" && r.Reasons[0].Text != c.text {
				t.Errorf("texte %q, attendu %q", r.Reasons[0].Text, c.text)
			}
		})
	}
}

// Une image que vous développez garde ses failles système sans correctif : la décision de la
// distribution ne les range pas (vous pouvez changer de base), seules les hypothèses d'avant.
func TestAssessDistroOwnImage(t *testing.T) {
	in := Input{
		Ecosystem: "Debian:13", Package: "libxml2", Container: true, EPSSKnown: true, EPSS: 0.05,
		Published: time.Now().Add(-365 * 24 * time.Hour), Distro: Distro{Status: "ignored", Note: "Minor issue"},
	}
	if r := Assess(in); has(r, "distro_ignored") || r.Level != Relevant {
		t.Fatalf("image développée : %s %v", r.Level, reasonCodes(r))
	}
	in.ThirdParty = true
	if r := Assess(in); !has(r, "distro_ignored") || r.Reasons[0].Basis != Detected {
		t.Fatalf("image utilisée telle quelle : %s %v", r.Level, reasonCodes(r))
	}
}

// Chaque raison tient sur une ligne du dashboard.
func TestReasonTextsShort(t *testing.T) {
	old := time.Now().Add(-365 * 24 * time.Hour)
	long := "Heap overflow in the e1000e NIC emulation lets a guest escape. " + rocker
	inputs := []Input{
		{Ecosystem: "npm", Package: "jest", Facts: PkgFacts{DevOnly: true}, Exposed: true, EPSSKnown: true, EPSS: 0.5},
		{Ecosystem: "npm", Package: "tar", Locations: []string{"usr/local/lib/node_modules/npm/node_modules/tar/package.json"}},
		{Ecosystem: "Debian:13", Package: "perl", Container: true, EPSSKnown: true, EPSS: 0.0004, Published: old, Vuln: Features{AV: "L", Minor: []string{"Debian:13"}}},
		{Ecosystem: "Debian:13", Package: "linux", Container: true},
		{Ecosystem: "Debian:13", Package: "linux", NotBooted: true},
		{Ecosystem: "Debian:13", Package: "x", Container: true, Stopped: true, ThirdParty: true, Summary: "Only affects Windows systems"},
		{Ecosystem: "Debian:13", Package: "qemu", Details: long, EPSSKnown: true, EPSS: 0.002, Published: old, Facts: PkgFacts{Binaries: []string{"qemu-utils", "qemu-block-extra", "qemu-guest-agent"}}},
		{Ecosystem: "Debian:13", Package: "curl", Summary: "SMB and LDAP and RTSP issue", EPSSKnown: true, EPSS: 0.002, Published: old, Distro: Distro{"ignored", "Minor issue, revisit when fixed upstream"}},
		{Ecosystem: "Debian:13", Package: "glibc", Container: true, Summary: "GLIBC_TUNABLES overflow"},
		{Ecosystem: "Go", Package: "stdlib", Vuln: Features{Imports: map[string][]string{"stdlib": {"archive/tar", "net/http/internal/chunked", "crypto/x509"}}}, Facts: PkgFacts{Reach: true, Linked: []string{"net/http"}}},
		{Ecosystem: "Debian:13", Package: "binutils", Distro: Distro{"postponed", "a very long and unusual explanation given by the Debian security team for this one"}},
		{Ecosystem: "Debian:13", Package: "postgresql-15", Service: ServiceStopped},
		{Ecosystem: "Debian:13", Package: "redis", Service: ServiceLoopback, Vuln: Features{AV: "N"}},
		{Ecosystem: "NVD", Package: "mongodb-org-server", Version: "7.0.5-rc0-very-long-build-tag+20261220", ByCPE: true, Exposed: true},
		{Ecosystem: "Go", Package: "github.com/grafana/grafana", Version: GoDevel, KEV: true},
		{Ecosystem: "npm", Package: "vite", Facts: PkgFacts{DevOnly: true, Path: "@strapi/strapi > @strapi/admin > @vitejs/plugin-react-swc > @swc/core > vite"}},
		{
			Ecosystem: "npm", Package: "vite", Container: true, Summary: "Vite dev server", Start: "npm run start:production → NODE_ENV=production node ./node_modules/.bin/strapi start --no-build",
			Facts: PkgFacts{Path: "@strapi/strapi > @strapi/admin > @vitejs/plugin-react-swc > @swc/core > vite"},
		},
		{Ecosystem: "npm", Package: "vite", Container: true, Start: "npm run dev → NODE_ENV=development vite --host 0.0.0.0 --port 5173 --strictPort"},
		{Ecosystem: "npm", Package: "vite", Container: true, KEV: true, Summary: "Vite dev server", Start: "npm start → node --enable-source-maps ./build/server/entry.server.js", Facts: PkgFacts{DevOnly: true}},
		{Ecosystem: "npm", Package: "vite", Container: true, KEV: true, Summary: "Vite dev server", Facts: PkgFacts{DevOnly: true}},
		{Ecosystem: "Debian:13", Package: "openssh", Container: true, KEV: true, Summary: "sshd when musl libc is used", Facts: PkgFacts{Binaries: []string{"openssh-client"}}},
		{Ecosystem: "Debian:13", Package: "libfoo", Container: true, KEV: true, EPSSKnown: true, EPSS: 0.9},
	}
	for _, in := range inputs {
		for _, r := range Assess(in).Reasons {
			if n := len([]rune(r.Text)); n > 90 {
				t.Errorf("%s : %d caractères : %q", r.Code, n, r.Text)
			}
		}
	}
}

// Les préfiltres d'OtherPlatform et de Disputed ne changent aucun résultat.
func TestTextPrefilters(t *testing.T) {
	words := []string{
		"windows", "WINDOWS", "macOS", "os x", "OS X", "only", "affects", "on", "in", "linux", "Unix", "microsoft",
		"specific to", "** DISPUTED **", "NOTE:", "note:", "dispute", "disputed", "Disputes", "later confirmed", "no longer disputed",
		"\u017f", "\u212a", "the", ".", "-", "windo ws", "disp uted", "window\u017f", "di\u017fputed", "maco\u017f", "o\u017f x",
	}
	r := rand.New(rand.NewPCG(3, 4))
	for range 20000 {
		var b strings.Builder
		for range 1 + r.IntN(10) {
			b.WriteString(words[r.IntN(len(words))])
			if r.IntN(3) > 0 {
				b.WriteByte(' ')
			}
		}
		s := b.String()
		cut := r.IntN(len(s) + 1)
		summary, details := s[:cut], s[cut:]
		text := summary + " " + details
		wantP := platformRe.MatchString(text) && !unixRe.MatchString(text)
		wantD := disputedRe.MatchString(text) && !confirmedRe.MatchString(text)
		if OtherPlatform(summary, details) != wantP || Disputed(summary, details) != wantD {
			t.Fatalf("%q | %q : plateforme %v (attendu %v), contestée %v (attendu %v)", summary, details,
				OtherPlatform(summary, details), wantP, Disputed(summary, details), wantD)
		}
	}
}

func TestNodeModulesTool(t *testing.T) {
	for loc, want := range map[string]string{
		"app/node_modules/@esbuild/linux-x64/bin/esbuild":                                                  "esbuild",
		"app/node_modules/esbuild/bin/esbuild":                                                             "esbuild",
		"app/node_modules/.pnpm/@esbuild+linux-arm64@0.21.5/node_modules/@esbuild/linux-arm64/bin/esbuild": "esbuild",
		"usr/lib/node_modules/@scope/tool/bin/tool":                                                        "@scope/tool",
		"node_modules/@biomejs/cli-linux-x64/biome":                                                        "@biomejs/cli-linux-x64",
		"usr/local/bin/esbuild":                                                                            "",
		"app/node_modules/esbuild-linux-64/bin/esbuild":                                                    "esbuild",
		"app/node_modules/lefthook-linux-x64/bin/lefthook":                                                 "lefthook",
		"app/node_modules/cloudflared/bin/cloudflared":                                                     "cloudflared",
		"app/node_modules/node-linux/bin/x":                                                                "node-linux",
	} {
		got, ok := NodeModulesTool([]string{loc})
		if got != want || ok != (want != "") {
			t.Errorf("%s : %q %v, attendu %q", loc, got, ok, want)
		}
	}
}
