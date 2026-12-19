package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// osvJSON fabrique une fiche OSV minimale avec son vecteur CVSS et, pour Go, ses imports.
func osvJSON(t *testing.T, id, vector, eco, name string, imports ...string) string {
	t.Helper()
	aff := map[string]any{"package": map[string]string{"name": name, "ecosystem": eco}}
	if len(imports) > 0 {
		var im []map[string]string
		for _, p := range imports {
			im = append(im, map[string]string{"path": p})
		}
		aff["ecosystem_specific"] = map[string]any{"imports": im}
	}
	b, err := json.Marshal(map[string]any{"id": id, "severity": []map[string]string{{"type": "CVSS_V3", "score": vector}}, "affected": []any{aff}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	vNet   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	vLocal = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
)

type seeded struct {
	n      int
	byName map[string]string // identifiant de faille → étiquette
}

// seedNoisy reproduit en petit le cas réel : un hôte, une application web exposée, une
// application interne, une image Node et un binaire Go, dont l'essentiel des failles est du bruit.
func seedNoisy(t *testing.T, st *Store) *seeded {
	t.Helper()
	ctx := context.Background()
	sd := &seeded{byName: map[string]string{}}
	score := func(sev string) float64 {
		return map[string]float64{"CRITICAL": 9.8, "HIGH": 7.5, "MEDIUM": 5.3, "LOW": 3.1}[sev]
	}
	var cves []string
	add := func(label, eco, name, version, sev, vec, summary string, imports ...string) string {
		sd.n++
		id := fmt.Sprintf("DEBIAN-CVE-2026-%04d", sd.n)
		if !strings.HasPrefix(eco, "Debian") {
			id = fmt.Sprintf("GHSA-%04d", sd.n)
		}
		cve := fmt.Sprintf("CVE-2026-%04d", sd.n)
		cves = append(cves, cve)
		must(t, st.UpsertVuln(ctx, Vuln{
			ID: id, Summary: summary, Details: summary, Severity: sev, Score: score(sev), CVEs: []string{cve},
			Published: time.Now().Add(-400 * 24 * time.Hour), Raw: osvJSON(t, id, vec, eco, name, imports...),
		}))
		must(t, st.SetPackageVulns(ctx, PkgKey{eco, name, version}, []PkgVuln{}))
		sd.byName[id] = label
		return id
	}
	_ = add
	vulnsOf := map[PkgKey][]PkgVuln{}
	link := func(label, eco, name, version, sev, vec, summary string, imports ...string) {
		id := add(label, eco, name, version, sev, vec, summary, imports...)
		k := PkgKey{eco, name, version}
		vulnsOf[k] = append(vulnsOf[k], PkgVuln{VulnID: id, Fixed: "99"})
	}

	const deb = "Debian:12"
	// Image de base Debian de l'application web : l'essentiel du bruit.
	curlTexts := []string{
		"curl: FTP-KRB bad message verification allows an attacker to bypass authentication",
		"curl: TELNET option IAC injection when using the --telnet-option command line option",
		"curl: SMB protocol libcurl crash with a malicious server",
		"curl: IMAP and POP3 STARTTLS response injection",
		"curl: LDAP URL parsing out-of-bounds read",
		"curl: NTLM type-2 message buffer overflow",
		"curl: --netrc password sent to the wrong host on redirect",
		"curl: TFTP blksize option buffer overflow",
		"curl: Schannel certificate revocation check bypass",
		"curl: gopher URL heap overflow",
		"curl: MQTT message length integer overflow",
		"curl: GnuTLS session resume bypasses certificate checks",
	}
	for i := 0; i < 36; i++ {
		sev := []string{"CRITICAL", "HIGH", "HIGH", "MEDIUM"}[i%4]
		link("curl-minor", deb, "curl", "7.88.1", sev, vNet, fmt.Sprintf("%s (variante %d)", curlTexts[i%len(curlTexts)], i/len(curlTexts)))
	}
	for i := 0; i < 8; i++ { // failles curl du cœur HTTP : à garder
		link("curl-http", deb, "curl", "7.88.1", "HIGH", vNet, fmt.Sprintf("curl: HTTP/2 stream reset use-after-free in libcurl (cas %d)", i))
	}
	for i := 0; i < 14; i++ {
		link("perl", deb, "perl", "5.36.0", []string{"CRITICAL", "HIGH", "MEDIUM"}[i%3], vNet, fmt.Sprintf("perl: Archive::Tar path traversal (cas %d)", i))
	}
	for i := 0; i < 24; i++ { // en-têtes du noyau livrés dans l'image
		link("kernel", deb, "linux", "6.1.0", []string{"CRITICAL", "HIGH", "HIGH", "MEDIUM"}[i%4], vLocal, fmt.Sprintf("linux: netfilter use-after-free (cas %d)", i))
	}
	for i := 0; i < 10; i++ {
		link("util-linux", deb, "util-linux", "2.38.1", "HIGH", vLocal, fmt.Sprintf("util-linux: mount privilege escalation (cas %d)", i))
	}
	for i := 0; i < 9; i++ {
		link("tar-git", deb, []string{"tar", "git", "systemd"}[i%3], "1.0", "HIGH", vNet, fmt.Sprintf("outil système: dépassement (cas %d)", i))
	}
	for i := 0; i < 12; i++ { // glibc : iconv et nscd
		link("glibc-minor", deb, "glibc", "2.36", []string{"HIGH", "MEDIUM", "CRITICAL"}[i%3], vNet, fmt.Sprintf("glibc: iconv ISO-2022 conversion overflow (cas %d)", i))
	}
	// Bibliothèques chargées par l'application : à garder.
	for i := 0; i < 4; i++ {
		link("openssl-core", deb, "openssl", "3.0.11", "HIGH", vNet, fmt.Sprintf("openssl: TLS handshake denial of service (cas %d)", i))
	}
	for i := 0; i < 3; i++ {
		link("libxml2", deb, "libxml2", "2.9.14", "MEDIUM", vNet, fmt.Sprintf("libxml2: parser use-after-free (cas %d)", i))
	}
	// Dépendances npm de l'application exposée.
	link("app-prod", "npm", "express", "4.17.1", "HIGH", vNet, "express: open redirect")
	link("app-prod", "npm", "jsonwebtoken", "8.5.0", "CRITICAL", vNet, "jsonwebtoken: signature bypass")
	for i := 0; i < 8; i++ { // outils de test
		link("app-dev", "npm", fmt.Sprintf("jest-dep-%d", i), "1.0.0", "HIGH", vNet, "dépendance de test: ReDoS")
	}
	for i := 0; i < 10; i++ { // npm embarqué dans l'image Node
		link("npm-internal", "npm", fmt.Sprintf("npm-dep-%d", i), "1.0.0", "HIGH", vNet, "dépendance interne de npm: ReDoS")
	}
	// Binaire Go (Argonis lui-même ou un outil) : stdlib, une partie seulement liée.
	for i := 0; i < 10; i++ {
		link("go-linked", "Go", "stdlib", "1.22.0", "HIGH", vNet, fmt.Sprintf("net/http: HTTP/2 rapid reset (cas %d)", i), "net/http")
	}
	for i := 0; i < 14; i++ {
		link("go-not-linked", "Go", "stdlib", "1.22.0", "CRITICAL", vNet, fmt.Sprintf("archive/tar: allocation excessive (cas %d)", i), "archive/tar")
	}

	for k, v := range vulnsOf {
		must(t, st.SetPackageVulns(ctx, k, v))
	}

	pk := func(eco, name, version, loc string, f func(*Pkg)) Pkg {
		p := Pkg{Ecosystem: eco, Name: name, Version: version, Location: loc}
		if f != nil {
			f(&p)
		}
		return p
	}
	web := []Pkg{
		pk(deb, "curl", "7.88.1", "var/lib/dpkg/status", nil), pk(deb, "perl", "5.36.0", "var/lib/dpkg/status", nil),
		pk(deb, "linux", "6.1.0", "var/lib/dpkg/status", nil), pk(deb, "util-linux", "2.38.1", "var/lib/dpkg/status", nil),
		pk(deb, "tar", "1.0", "var/lib/dpkg/status", nil), pk(deb, "git", "1.0", "var/lib/dpkg/status", nil), pk(deb, "systemd", "1.0", "var/lib/dpkg/status", nil),
		pk(deb, "glibc", "2.36", "var/lib/dpkg/status", nil), pk(deb, "openssl", "3.0.11", "var/lib/dpkg/status", nil), pk(deb, "libxml2", "2.9.14", "var/lib/dpkg/status", nil),
		pk("npm", "express", "4.17.1", "app/package-lock.json", nil), pk("npm", "jsonwebtoken", "8.5.0", "app/package-lock.json", nil),
	}
	for i := 0; i < 8; i++ {
		web = append(web, pk("npm", fmt.Sprintf("jest-dep-%d", i), "1.0.0", "app/package-lock.json", func(p *Pkg) { p.DevOnly = true }))
	}
	for i := 0; i < 10; i++ {
		web = append(web, pk("npm", fmt.Sprintf("npm-dep-%d", i), "1.0.0", fmt.Sprintf("usr/local/lib/node_modules/npm/node_modules/npm-dep-%d/package.json", i), nil))
	}
	must(t, st.ReplacePackages(ctx, "image:web", web, ""))

	// Hôte : même Debian, pas de conteneur → seules les règles « détectées » s'appliquent.
	host := []Pkg{
		pk(deb, "linux", "6.1.0", "var/lib/dpkg/status", nil), pk(deb, "openssl", "3.0.11", "var/lib/dpkg/status", nil),
		pk("Go", "stdlib", "1.22.0", "usr/local/bin/tool", func(p *Pkg) { p.Reach = true; p.Linked = []string{"net/http", "crypto/tls"} }),
	}
	must(t, st.ReplacePackages(ctx, "host:vps1", host, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/host", Kind: "host", Name: "vps1", Source: "host:vps1"},
		{ID: "vps1/container:web", Kind: "container", Name: "web", Source: "image:web", CoolifyFQDN: "https://blog.exemple.org"},
	}, ""))

	// EPSS : très bas partout, sauf les failles HTTP/2 de curl et les deux failles npm.
	var scores []intel.EPSS
	for i, c := range cves {
		sc := 0.0004
		if lbl := sd.byName[idOf(c, st, t)]; lbl == "curl-http" || lbl == "app-prod" || lbl == "go-linked" || lbl == "openssl-core" {
			sc = 0.2 + float64(i%5)*0.1
		}
		scores = append(scores, intel.EPSS{CVE: c, Score: sc, Percentile: 0.5})
	}
	must(t, st.SaveEPSS(ctx, cves, scores))
	return sd
}

// idOf retrouve l'identifiant de faille d'une CVE du jeu de test.
func idOf(cve string, st *Store, t *testing.T) string {
	t.Helper()
	var id string
	if err := st.db.QueryRowContext(t.Context(), `SELECT vuln_id FROM vuln_cves WHERE cve=?`, cve).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestNoiseReduction(t *testing.T) {
	st := openTest(t)
	sd := seedNoisy(t, st)
	ctx := context.Background()

	all, err := st.Findings(ctx, FindingFilter{Limit: 100000})
	must(t, err)
	byLabel := map[string]map[string]int{}
	counts := map[string]int{}
	critHigh := map[string]int{}
	for _, f := range all {
		counts[f.Relevance]++
		if f.Severity == "CRITICAL" || f.Severity == "HIGH" {
			critHigh[f.Relevance]++
		}
		l := sd.byName[f.VulnID]
		if byLabel[l] == nil {
			byLabel[l] = map[string]int{}
		}
		byLabel[l][f.Relevance]++
	}
	t.Logf("constats (cible × paquet × faille) : %d", len(all))
	t.Logf("critiques+hautes avant : %d ; après (pertinentes) : %d", critHigh[relevance.Relevant]+critHigh[relevance.Unlikely]+critHigh[relevance.Unused], critHigh[relevance.Relevant])
	t.Logf("pertinentes %d, probablement non atteignables %d, non utilisées %d", counts[relevance.Relevant], counts[relevance.Unlikely], counts[relevance.Unused])
	for l, m := range byLabel {
		t.Logf("  %-14s pertinente=%d improbable=%d inutilisée=%d", l, m[relevance.Relevant], m[relevance.Unlikely], m[relevance.Unused])
	}

	// Les familles à garder ne sont jamais rangées dans le bruit sur le conteneur exposé.
	for _, keep := range []string{"curl-http", "openssl-core", "app-prod", "go-linked"} {
		if m := byLabel[keep]; m[relevance.Unlikely]+m[relevance.Unused] > 0 {
			t.Errorf("%s ne doit pas être du bruit: %v", keep, m)
		}
	}
	// Les familles de bruit le sont.
	// Le noyau d'un conteneur est du bruit ; celui de l'hôte reste à examiner.
	if m := byLabel["kernel"]; m[relevance.Relevant] != 24 || m[relevance.Unused] != 24 {
		t.Errorf("noyau: attendu 24 pertinentes (hôte) et 24 non utilisées (conteneur), vu %v", m)
	}
	for _, noisy := range []string{"curl-minor", "perl", "util-linux", "tar-git", "glibc-minor", "app-dev", "npm-internal", "go-not-linked", "libxml2"} {
		if m := byLabel[noisy]; m[relevance.Relevant] > 0 {
			t.Errorf("%s doit être du bruit: %v", noisy, m)
		}
	}
	if red := 1 - float64(counts[relevance.Relevant])/float64(len(all)); red < 0.6 {
		t.Errorf("réduction %.0f %% : trop faible", red*100)
	} else {
		t.Logf("réduction du bruit : %.0f %%", red*100)
	}

	// Le filtre ne retire jamais l'information : tout reste consultable.
	rel, _ := st.Findings(ctx, FindingFilter{Relevance: relevance.Relevant, Limit: 100000})
	noise, _ := st.Findings(ctx, FindingFilter{Relevance: "noise", Limit: 100000})
	if len(rel)+len(noise) != len(all) {
		t.Errorf("pertinentes %d + bruit %d != total %d", len(rel), len(noise), len(all))
	}
	for _, f := range noise {
		if len(f.Reasons) == 0 {
			t.Errorf("%s rangé en bruit sans raison", f.VulnID)
		}
	}
	// Les pertinentes passent en tête de la liste complète.
	for i, f := range all[:len(rel)] {
		if f.Relevance != relevance.Relevant {
			t.Fatalf("rang %d: %s, attendu pertinente", i, f.Relevance)
		}
	}

	ov, err := st.Overview(ctx)
	must(t, err)
	t.Logf("vue d'ensemble : %d failles (cible, faille) dont %d pertinentes et %d bruit ; urgentes %d dont pertinentes %d",
		ov.Counts.Total(), ov.Relevant.Total(), ov.Noise, ov.Urgent, ov.UrgentRelevant)
	if ov.Relevant.Total()+ov.Noise != ov.Counts.Total() {
		t.Errorf("pertinentes %d + bruit %d != total %d", ov.Relevant.Total(), ov.Noise, ov.Counts.Total())
	}
	if ov.UrgentRelevant > ov.Urgent {
		t.Error("urgentes pertinentes > urgentes")
	}
}

// Une faille exploitée en vrai (KEV) reste pertinente même dans un outil système.
func TestKEVOverridesAssumption(t *testing.T) {
	st := openTest(t)
	seedNoisy(t, st)
	ctx := context.Background()
	id := idOf("CVE-2026-0001", st, t) // première faille curl mineure
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2026-0001"}}))
	fs, err := st.Findings(ctx, FindingFilter{VulnID: id, Limit: 10})
	must(t, err)
	for _, f := range fs {
		if f.Relevance != relevance.Relevant {
			t.Errorf("%s/%s: KEV doit rester pertinente, vu %s", f.TargetName, f.Package, f.Relevance)
		}
	}
}

func TestFeaturesBackfill(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	must(t, st.UpsertVuln(ctx, Vuln{ID: "GO-1", Severity: "HIGH", Raw: osvJSON(t, "GO-1", vLocal, "Go", "stdlib", "net/http")}))
	// Simule une base antérieure : colonnes vides, version d'extraction 0.
	_, err := st.db.ExecContext(t.Context(), `UPDATE vulns SET av='', imports='', feat_v=0`)
	must(t, err)
	must(t, backfillVulnFeatures(t.Context(), st.db))
	var av, imp string
	must(t, st.db.QueryRowContext(t.Context(), `SELECT av, imports FROM vulns WHERE id='GO-1'`).Scan(&av, &imp))
	if av != "L" || !strings.Contains(imp, "net/http") {
		t.Errorf("après rattrapage: av=%q imports=%q", av, imp)
	}
}
