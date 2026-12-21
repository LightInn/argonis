package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// autoHost : un hôte Debian 13 dont openssl a un correctif de sécurité urgent, et
// unattended-upgrades actif, passé il y a 6 h, avec openssl en attente dans la poche de sécurité.
func autoHost(t *testing.T, kev bool) (*Store, *report.AutoUpdates) {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "host:db1", []Pkg{{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SyncTargets(ctx, "db1", []Target{{ID: "db1/host", Kind: "host", Name: "db1", Source: "host:db1"}}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-CVE-1", Severity: "CRITICAL", Score: 10, Published: time.Now().Add(-90 * 24 * time.Hour)}))
	// Machine non exposée, EPSS 2 % : rien qui ne puisse attendre la nuit.
	_, err := st.db.ExecContext(ctx, `INSERT INTO vuln_cves(vuln_id, cve) VALUES ('DEBIAN-CVE-1', 'CVE-2026-1');
INSERT INTO epss(cve, score, percentile, fetched_at) VALUES ('CVE-2026-1', 0.02, 0.5, '2026-12-20T00:00:00Z')`)
	must(t, err)
	if kev {
		_, err := st.db.ExecContext(ctx, `INSERT INTO kev(cve, added) VALUES ('CVE-2026-1', '2026-12-20')`)
		must(t, err)
	}
	// Vue sans correctif il y a un mois, corrigée depuis : le correctif est récent.
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1-1"}, []PkgVuln{{VulnID: "DEBIAN-CVE-1"}}))
	_, err = st.db.ExecContext(ctx, `UPDATE package_vulns SET first_seen = ?`, time.Now().Add(-30*24*time.Hour).UTC().Format(time.RFC3339))
	must(t, err)
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1-1"}, []PkgVuln{{VulnID: "DEBIAN-CVE-1", Fixed: "3.5.4-1~deb13u1"}}))
	au := &report.AutoUpdates{Tool: report.AutoAPT, Enabled: true, SecurityOnly: true, LastRun: time.Now().Add(-6 * time.Hour), Lists: true, Pending: []string{"openssl"}}
	must(t, st.ReplaceAutoUpdates(ctx, "db1/host", au))
	return st, au
}

func hostAction(t *testing.T, st *Store) Action {
	t.Helper()
	plan, err := st.Actions(context.Background(), "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.Kind == ActHost {
			return a
		}
	}
	t.Fatalf("pas de geste de l'hôte : %+v", plan.Actions)
	return Action{}
}

func TestAutoUpdatesPending(t *testing.T) {
	st, _ := autoHost(t, false)
	a := hostAction(t, st)
	if a.Auto == nil || a.Auto.State != AutoPending || a.Urgent || !strings.Contains(a.Title, "s'installeront seuls cette nuit") ||
		!strings.Contains(a.Steps[0], "unattended-upgrades est actif sur db1") {
		t.Fatalf("geste : %q, urgent %v, auto %+v, étapes %q", a.Title, a.Urgent, a.Auto, a.Steps)
	}
	// Faille publiée hier, vue d'emblée avec son correctif : récente aussi.
	ctx := context.Background()
	_, err := st.db.ExecContext(ctx, `UPDATE package_vulns SET first_seen = fixed_seen;
UPDATE vulns SET published = ?`, time.Now().Add(-24*time.Hour).UTC().Format(time.RFC3339))
	must(t, err)
	if a := hostAction(t, st); a.Auto == nil || a.Auto.State != AutoPending {
		t.Fatalf("publiée hier : %q, auto %+v", a.Title, a.Auto)
	}
}

func TestAutoUpdatesUnchanged(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func(st *Store, au *report.AutoUpdates){
		"hors de la poche de sécurité": func(st *Store, au *report.AutoUpdates) {
			au.Pending = nil
			must(t, st.ReplaceAutoUpdates(ctx, "db1/host", au))
		},
		"listes illisibles": func(st *Store, au *report.AutoUpdates) {
			au.Lists = false
			must(t, st.ReplaceAutoUpdates(ctx, "db1/host", au))
		},
		"outil inactif": func(st *Store, au *report.AutoUpdates) {
			au.Enabled = false
			must(t, st.ReplaceAutoUpdates(ctx, "db1/host", au))
		},
		"aucun outil": func(st *Store, _ *report.AutoUpdates) {
			must(t, st.ReplaceAutoUpdates(ctx, "db1/host", nil))
		},
		// Base d'avant la colonne : on ne sait pas depuis quand le correctif est paru.
		"apparition du correctif inconnue": func(st *Store, _ *report.AutoUpdates) {
			_, err := st.db.ExecContext(ctx, `UPDATE package_vulns SET fixed_seen = ''`)
			must(t, err)
		},
		// Argonis vient d'arriver : une faille de 3 mois vue d'emblée avec son correctif n'a
		// pas un correctif « paru il y a moins de 48 h ».
		"première analyse d'une vieille faille": func(st *Store, _ *report.AutoUpdates) {
			_, err := st.db.ExecContext(ctx, `UPDATE package_vulns SET first_seen = fixed_seen`)
			must(t, err)
		},
		"machine exposée": func(st *Store, _ *report.AutoUpdates) {
			must(t, st.SyncTargets(ctx, "db1", []Target{{ID: "db1/host", Kind: "host", Name: "db1", Source: "host:db1", PublicPorts: []string{"22/tcp"}}}, ""))
		},
		"EPSS de 10 % ou plus": func(st *Store, _ *report.AutoUpdates) {
			_, err := st.db.ExecContext(ctx, `UPDATE epss SET score = 0.1`)
			must(t, err)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			st, au := autoHost(t, false)
			mutate(st, au)
			if a := hostAction(t, st); a.Auto != nil || a.Title != "Mettre à jour les paquets système de db1" {
				t.Fatalf("geste : %q, urgent %v, auto %+v", a.Title, a.Urgent, a.Auto)
			}
		})
	}
	// Une faille exploitée n'attend pas la nuit.
	st, _ := autoHost(t, true)
	if a := hostAction(t, st); a.Auto != nil || !a.Urgent {
		t.Fatalf("KEV : %q, urgent %v, auto %+v", a.Title, a.Urgent, a.Auto)
	}
}

func TestAutoUpdatesStalled(t *testing.T) {
	ctx := context.Background()
	old := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	cases := map[string]func(st *Store, au *report.AutoUpdates){
		"correctif paru il y a 3 jours": func(st *Store, _ *report.AutoUpdates) {
			_, err := st.db.ExecContext(ctx, `UPDATE package_vulns SET fixed_seen = ?`, old)
			must(t, err)
		},
		"dernier passage il y a 3 jours": func(st *Store, au *report.AutoUpdates) {
			au.LastRun = time.Now().Add(-72 * time.Hour)
			must(t, st.ReplaceAutoUpdates(ctx, "db1/host", au))
		},
		"passé depuis le correctif sans l'installer": func(st *Store, au *report.AutoUpdates) {
			_, err := st.db.ExecContext(ctx, `UPDATE package_vulns SET fixed_seen = ?`, time.Now().Add(-40*time.Hour).UTC().Format(time.RFC3339))
			must(t, err)
			au.LastRun = time.Now().Add(-2 * time.Hour)
			must(t, st.ReplaceAutoUpdates(ctx, "db1/host", au))
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			st, au := autoHost(t, false)
			mutate(st, au)
			a := hostAction(t, st)
			if a.Auto == nil || a.Auto.State != AutoStalled || a.Title != "unattended-upgrades ne passe plus sur db1" ||
				!strings.Contains(a.Steps[1], "apt-daily-upgrade.timer") {
				t.Fatalf("geste : %q, urgent %v, auto %+v, étapes %q", a.Title, a.Urgent, a.Auto, a.Steps)
			}
		})
	}
}

// fixed_seen : posé quand un correctif paraît, gardé quand seule sa version change, effacé
// quand il disparaît.
func TestFixedSeen(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	k := PkgKey{"Debian:13", "openssl", "3.5.1-1"}
	seen := func() string {
		var v string
		must(t, st.db.QueryRowContext(ctx, `SELECT fixed_seen FROM package_vulns`).Scan(&v))
		return v
	}
	must(t, st.SetPackageVulns(ctx, k, []PkgVuln{{VulnID: "V"}}))
	if seen() != "" {
		t.Fatal("sans correctif : date posée")
	}
	must(t, st.SetPackageVulns(ctx, k, []PkgVuln{{VulnID: "V", Fixed: "3.5.2"}}))
	first := seen()
	if first == "" {
		t.Fatal("correctif paru : pas de date")
	}
	_, err := st.db.ExecContext(ctx, `UPDATE package_vulns SET fixed_seen = '2026-01-01T00:00:00Z'`)
	must(t, err)
	must(t, st.SetPackageVulns(ctx, k, []PkgVuln{{VulnID: "V", Fixed: "3.5.3"}}))
	if seen() != "2026-01-01T00:00:00Z" {
		t.Fatalf("version corrigée changée : %q", seen())
	}
	must(t, st.SetPackageVulns(ctx, k, []PkgVuln{{VulnID: "V"}}))
	if seen() != "" {
		t.Fatalf("correctif retiré : %q", seen())
	}
}
