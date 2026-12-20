package relevance

import (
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
