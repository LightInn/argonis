package store

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
)

// Texte réel de DEBIAN-CVE-2022-36648 : pas de résumé, faille contestée, émulation d'un
// périphérique de qemu, sans correctif dans Debian.
const rockerDetails = "The hardware emulation in the of_dpa_cmd_add_l2_flood of rocker device model in QEMU, as used in 7.0.0 and earlier, allows remote attackers to crash the host qemu and potentially execute code on the host via execute a malformed program in the guest OS. Note: This has been disputed by multiple third parties as not a valid vulnerability due to the rocker device not falling within the virtualization use case."

// Un hôte Debian 13 comme celui du propriétaire : qemu-utils seul (paquet source qemu),
// binutils sans correctif, un conteneur avec le même binutils.
func seedHost(t *testing.T, st *Store) {
	t.Helper()
	ctx := context.Background()
	const deb = "Debian:13"
	old := time.Now().Add(-400 * 24 * time.Hour)
	dpkg := "var/lib/dpkg/status"
	must(t, st.ReplacePackages(ctx, "host:srv-a", []Pkg{
		{Ecosystem: deb, Name: "qemu", Version: "1:10.0.2+ds-2", PURL: "pkg:deb/debian/qemu-utils@1%3A10.0.2%2Bds-2?arch=amd64&distro=debian-13&source=qemu", Location: dpkg},
		{Ecosystem: deb, Name: "qemu", Version: "1:10.0.2+ds-2", PURL: "pkg:deb/debian/qemu-block-extra@1%3A10.0.2%2Bds-2?arch=amd64&distro=debian-13&source=qemu", Location: dpkg},
		{Ecosystem: deb, Name: "binutils", Version: "2.44-3", PURL: "pkg:deb/debian/binutils@2.44-3?arch=amd64&distro=debian-13", Location: dpkg},
	}, ""))
	must(t, st.ReplacePackages(ctx, "image:app", []Pkg{
		{Ecosystem: deb, Name: "libxml2", Version: "2.12.7", PURL: "pkg:deb/debian/libxml2@2.12.7?arch=amd64&distro=debian-13", Location: dpkg},
	}, ""))
	must(t, st.SyncTargets(ctx, "srv-a", []Target{
		{ID: "srv-a/host", Kind: "host", Name: "srv-a", Source: "host:srv-a"},
		{ID: "srv-a/container:app", Kind: "container", Name: "app", Source: "image:app", CoolifyGit: "git@x:y"},
	}, ""))
	for _, v := range []Vuln{
		{ID: "DEBIAN-CVE-2022-36648", Details: rockerDetails, Severity: "CRITICAL", Score: 10, CVEs: []string{"CVE-2022-36648"}, Published: old},
		{ID: "DEBIAN-CVE-2025-1000", Details: "A heap overflow in objdump when parsing crafted ELF files. Second sentence.", Severity: "HIGH", Score: 7.8, CVEs: []string{"CVE-2025-1000"}, Published: old},
		{ID: "DEBIAN-CVE-2025-1001", Details: "Stack overflow in ld.", Severity: "HIGH", Score: 7.8, CVEs: []string{"CVE-2025-1001"}, Published: old},
		{ID: "DEBIAN-CVE-2025-2000", Details: "Out-of-bounds read in xmlParseChunk.", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2025-2000"}, Published: old},
		{ID: "DEBIAN-CVE-2025-3000", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2025-3000"}, Published: old},
	} {
		must(t, st.UpsertVuln(ctx, v))
	}
	must(t, st.SetPackageVulns(ctx, PkgKey{deb, "qemu", "1:10.0.2+ds-2"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2022-36648"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{deb, "binutils", "2.44-3"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2025-1000"}, {VulnID: "DEBIAN-CVE-2025-1001"}, {VulnID: "DEBIAN-CVE-2025-3000"}}))
	must(t, st.SetPackageVulns(ctx, PkgKey{deb, "libxml2", "2.12.7"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2025-2000", Fixed: "2.12.7+dfsg-3"}}))
	cves := []string{"CVE-2022-36648", "CVE-2025-1000", "CVE-2025-1001", "CVE-2025-2000", "CVE-2025-3000"}
	var scores []intel.EPSS
	for _, c := range cves {
		scores = append(scores, intel.EPSS{CVE: c, Score: 0.002, Percentile: 0.3})
	}
	must(t, st.SaveEPSS(ctx, cves, scores))
	must(t, st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-2025-1001"}}))
	must(t, st.SaveNVD(ctx, []intel.CVSS{{CVE: "CVE-2025-3000", Description: "Use-after-free in gold linker. More text."}}))
}

func TestHostNoise(t *testing.T) {
	st := openTest(t)
	seedHost(t, st)
	fs, err := st.Findings(context.Background(), FindingFilter{All: true, Limit: 100})
	must(t, err)
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.VulnID] = f
	}
	codes := func(f Finding) []string {
		var out []string
		for _, r := range f.Reasons {
			out = append(out, r.Code)
		}
		return out
	}
	want := []struct{ id, level, code string }{
		{"DEBIAN-CVE-2022-36648", relevance.Unused, "surface_not_installed"}, // qemu-utils seul, contestée
		{"DEBIAN-CVE-2025-1000", relevance.Unlikely, "no_fix_low_epss"},      // hôte, sans correctif, EPSS 0,2 %
		{"DEBIAN-CVE-2025-1001", relevance.Relevant, "kev"},                  // même cas, mais exploitée en vrai
		{"DEBIAN-CVE-2025-2000", relevance.Unlikely, "low_epss"},             // conteneur : règle d'avant
	}
	for _, w := range want {
		f, ok := got[w.id]
		if !ok {
			t.Fatalf("%s absent", w.id)
		}
		if f.Relevance != w.level || !slices.Contains(codes(f), w.code) {
			t.Errorf("%s : %s %v, attendu %s avec %s", w.id, f.Relevance, codes(f), w.level, w.code)
		}
	}
	q := got["DEBIAN-CVE-2022-36648"]
	if q.Installed() != "qemu-block-extra, qemu-utils" || q.Package != "qemu" {
		t.Errorf("paquets installés : %q (%v)", q.Installed(), q.Binaries)
	}
	if !slices.Contains(codes(q), "disputed") {
		t.Errorf("contestée non signalée : %v", codes(q))
	}
	if !strings.HasPrefix(q.Summary, "The hardware emulation in the of_dpa_cmd_add_l2_flood") {
		t.Errorf("résumé : %q", q.Summary)
	}
	if s := got["DEBIAN-CVE-2025-1000"].Summary; s != "A heap overflow in objdump when parsing crafted ELF files." {
		t.Errorf("résumé tiré des détails : %q", s)
	}
	if s := got["DEBIAN-CVE-2025-3000"].Summary; s != "Use-after-free in gold linker." {
		t.Errorf("résumé tiré du NIST : %q", s)
	}
	if b := got["DEBIAN-CVE-2025-1000"].Installed(); b != "" {
		t.Errorf("binutils : paquet binaire du même nom, rien à montrer, vu %q", b)
	}
	if v, err := st.GetVuln(context.Background(), WholeFleet, "DEBIAN-CVE-2025-3000"); err != nil || v.Summary != "Use-after-free in gold linker." {
		t.Errorf("fiche : %q %v", v.Summary, err)
	}
}

// Les fiches enregistrées sans résumé en reçoivent un à la montée de version.
func TestSummaryBackfill(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CVE-2022-36648", Details: rockerDetails, Severity: "CRITICAL"}))
	_, err := st.db.ExecContext(ctx, `UPDATE vulns SET summary='', feat_v=2`)
	must(t, err)
	must(t, backfillVulnFeatures(ctx, st.db))
	var summary string
	must(t, st.db.QueryRowContext(ctx, `SELECT summary FROM vulns`).Scan(&summary))
	if !strings.HasPrefix(summary, "The hardware emulation") || !strings.HasSuffix(summary, "…") {
		t.Errorf("résumé après rattrapage : %q", summary)
	}
}

func TestPurlName(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:deb/debian/qemu-utils@1%3A10.0.2%2Bds-2?arch=amd64&source=qemu": "qemu-utils",
		"pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=amd64":                 "libstdc++6",
		"pkg:apk/alpine/busybox-binsh@1.36.1-r29?arch=x86_64":                "busybox-binsh",
		"":             "",
		"pas une purl": "",
	} {
		if got := purlName(purl); got != want {
			t.Errorf("purlName(%q) = %q, attendu %q", purl, got, want)
		}
	}
}

// Une décision du suivi de Debian range la faille, avec sa raison ; elle ne touche ni une
// faille exploitée, ni un paquet d'une autre version de Debian.
func TestDistroStatusInSnapshot(t *testing.T) {
	st := openTest(t)
	seedHost(t, st)
	ctx := context.Background()
	must(t, st.SaveEPSS(ctx, []string{"CVE-2025-1000"}, []intel.EPSS{{CVE: "CVE-2025-1000", Score: 0.05, Percentile: 0.9}}))
	level := func(id string) (string, []relevance.Reason) {
		fs, err := st.Findings(ctx, FindingFilter{All: true, VulnID: id, Limit: 10})
		must(t, err)
		if len(fs) != 1 {
			t.Fatalf("%s : %d constats", id, len(fs))
		}
		return fs[0].Relevance, fs[0].Reasons
	}
	if l, _ := level("DEBIAN-CVE-2025-1000"); l != relevance.Relevant {
		t.Fatalf("EPSS 5 %% sans décision : %s", l)
	}
	must(t, st.ReplaceDistroStatus(ctx, []string{"Debian:13", "Debian:12"}, []intel.DistroStatus{
		{Ecosystem: "Debian:13", Source: "binutils", CVE: "CVE-2025-1000", Status: intel.DistroIgnored, Note: "Minor issue"},
		{Ecosystem: "Debian:13", Source: "binutils", CVE: "CVE-2025-1001", Status: intel.DistroIgnored, Note: "Minor issue"}, // KEV
		{Ecosystem: "Debian:12", Source: "libxml2", CVE: "CVE-2025-2000", Status: intel.DistroIgnored},                       // autre version
	}))
	l, rs := level("DEBIAN-CVE-2025-1000")
	if l != relevance.Unlikely || rs[0].Code != "distro_ignored" || rs[0].Text != "Debian ne corrigera pas : impact mineur." {
		t.Errorf("décision de Debian : %s %+v", l, rs)
	}
	if l, _ := level("DEBIAN-CVE-2025-1001"); l != relevance.Relevant {
		t.Errorf("KEV : %s", l)
	}
	// Exploitation probable : la décision de Debian ne masque plus rien.
	must(t, st.SaveEPSS(ctx, []string{"CVE-2025-1000"}, []intel.EPSS{{CVE: "CVE-2025-1000", Score: 0.6, Percentile: 0.99}}))
	if l, _ := level("DEBIAN-CVE-2025-1000"); l != relevance.Relevant {
		t.Errorf("EPSS 60 %% : %s", l)
	}
	if _, rs := level("DEBIAN-CVE-2025-2000"); slices.ContainsFunc(rs, func(r relevance.Reason) bool { return r.Code == "distro_ignored" }) {
		t.Error("décision d'une autre version appliquée")
	}
}

// Même image, deux cibles : utilisée telle quelle, la décision de Debian range la faille
// système sans correctif ; développée par le propriétaire (dépôt git Coolify), elle reste.
func TestDistroStatusImages(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	const deb = "Debian:13"
	must(t, st.ReplacePackages(ctx, "image:web", []Pkg{
		{Ecosystem: deb, Name: "libxml2", Version: "2.12.7", PURL: "pkg:deb/debian/libxml2@2.12.7?arch=amd64&distro=debian-13", Location: "var/lib/dpkg/status"},
	}, ""))
	must(t, st.SyncTargets(ctx, "n", []Target{
		{ID: "n/container:tiers", Kind: "container", Name: "tiers", Source: "image:web", Image: "nginx:1.27", ImageDigest: "sha256:aa"},
		{ID: "n/container:maison", Kind: "container", Name: "maison", Source: "image:web", Image: "nginx:1.27", ImageDigest: "sha256:aa", CoolifyGit: "git@x:moi/site"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CVE-2025-6000", Details: "Out-of-bounds read in xmlSchema.", Severity: "HIGH", Score: 7.5, CVEs: []string{"CVE-2025-6000"}, Published: time.Now().Add(-400 * 24 * time.Hour)}))
	must(t, st.SetPackageVulns(ctx, PkgKey{deb, "libxml2", "2.12.7"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2025-6000"}}))
	must(t, st.SaveEPSS(ctx, []string{"CVE-2025-6000"}, []intel.EPSS{{CVE: "CVE-2025-6000", Score: 0.05}}))
	must(t, st.ReplaceDistroStatus(ctx, []string{deb}, []intel.DistroStatus{{Ecosystem: deb, Source: "libxml2", CVE: "CVE-2025-6000", Status: intel.DistroNoDSA, Note: "Minor issue"}}))
	fs, err := st.Findings(ctx, FindingFilter{All: true, Limit: 10})
	must(t, err)
	got := map[string]Finding{}
	for _, f := range fs {
		got[f.TargetID] = f
	}
	codes := func(f Finding) (out []string) {
		for _, r := range f.Reasons {
			out = append(out, r.Code)
		}
		return out
	}
	if f := got["n/container:tiers"]; f.Relevance != relevance.Unlikely || f.Reasons[0].Code != "distro_nodsa" {
		t.Errorf("image utilisée telle quelle : %s %v", f.Relevance, codes(f))
	}
	if f := got["n/container:maison"]; slices.Contains(codes(f), "distro_nodsa") {
		t.Errorf("image développée rangée par Debian : %s %v", f.Relevance, codes(f))
	}
}
