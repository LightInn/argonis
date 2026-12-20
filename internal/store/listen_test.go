package store

import (
	"context"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// Un openssh-server sans correctif et peu exploité sur l'hôte : à examiner tant qu'on ne sait pas si
// sshd écoute, masquable quand le relevé d'écoute est complet et ne le cite pas, à examiner
// de nouveau dès qu'il écoute, ou quand le relevé redevient inconnu.
func TestHostListenServicesKnown(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	const deb = "Debian:13"
	old := time.Now().Add(-400 * 24 * time.Hour)
	must(t, st.ReplacePackages(ctx, "host:xenos", []Pkg{
		{Ecosystem: deb, Name: "openssh", Version: "1:10.0p1-7", PURL: "pkg:deb/debian/openssh-client@1%3A10.0p1-7?arch=amd64&distro=debian-13&source=openssh", Location: "var/lib/dpkg/status"},
		{Ecosystem: deb, Name: "openssh", Version: "1:10.0p1-7", PURL: "pkg:deb/debian/openssh-server@1%3A10.0p1-7?arch=amd64&distro=debian-13&source=openssh", Location: "var/lib/dpkg/status"},
	}, ""))
	must(t, st.SyncTargets(ctx, "xenos", []Target{{ID: "xenos/host", Kind: "host", Name: "xenos", Source: "host:xenos"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CVE-2025-4000", Details: "Flaw in ssh-agent.", Severity: "MEDIUM", Score: 5.3, CVEs: []string{"CVE-2025-4000"}, Published: old}))
	must(t, st.SetPackageVulns(ctx, PkgKey{deb, "openssh", "1:10.0p1-7"}, []PkgVuln{{VulnID: "DEBIAN-CVE-2025-4000"}}))
	must(t, st.SaveEPSS(ctx, []string{"CVE-2025-4000"}, []intel.EPSS{{CVE: "CVE-2025-4000", Score: 0.002}}))

	level := func() string {
		t.Helper()
		fs, err := st.Findings(ctx, FindingFilter{All: true, Limit: 10})
		must(t, err)
		if len(fs) != 1 {
			t.Fatalf("constats : %d", len(fs))
		}
		return fs[0].Relevance
	}
	steps := []struct {
		name   string
		listen *report.Listen
		want   string
	}{
		{"écoute inconnue", nil, relevance.Relevant},
		{"relevé incomplet", &report.Listen{Sources: []string{"chrony"}}, relevance.Relevant},
		{"relevé complet, sshd n'écoute pas", &report.Listen{Complete: true, Sources: []string{"chrony"}}, relevance.Unlikely},
		{"relevé complet, sshd écoute", &report.Listen{Complete: true, Sources: []string{"chrony", "openssh"}}, relevance.Relevant},
		{"relevé incomplet, sshd écoute", &report.Listen{Sources: []string{"openssh"}}, relevance.Relevant},
		{"relevé retiré", nil, relevance.Relevant},
	}
	for _, s := range steps {
		must(t, st.ReplaceHostListen(ctx, "xenos/host", s.listen))
		if got := level(); got != s.want {
			t.Errorf("%s : %s, attendu %s", s.name, got, s.want)
		}
	}
}

// Une réécriture à l'identique ne fait pas recalculer les constats.
func TestHostListenUnchanged(t *testing.T) {
	st := openTest(t)
	ctx := context.Background()
	must(t, st.SyncTargets(ctx, "xenos", []Target{{ID: "xenos/host", Kind: "host", Name: "xenos", Source: "host:xenos"}}, ""))
	l := &report.Listen{Complete: true, Sources: []string{"openssh"}}
	must(t, st.ReplaceHostListen(ctx, "xenos/host", l))
	before := dataGen(t, st)
	must(t, st.ReplaceHostListen(ctx, "xenos/host", l))
	if dataGen(t, st) != before {
		t.Fatal("réécriture identique comptée comme un changement")
	}
	must(t, st.ReplaceHostListen(ctx, "xenos/host", &report.Listen{Complete: true}))
	if dataGen(t, st) == before {
		t.Fatal("changement non compté")
	}
}

func dataGen(t *testing.T, st *Store) int64 {
	t.Helper()
	var n int64
	must(t, st.db.QueryRowContext(context.Background(), `SELECT COALESCE((SELECT n FROM data_gen WHERE id = 1), 0)`).Scan(&n))
	return n
}
