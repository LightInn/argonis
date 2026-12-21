package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Une base sans sauvegarde trouvée a un geste d'entretien, jamais urgent, sans commande ; une
// base sauvegardée, un cache, une base arrêtée ou une base dont rien n'est su n'en ont pas. Une
// base de Coolify sans sauvegarde planifiée, ou dont la dernière réussie est ancienne, aussi.
// La décision « sauvegardée ailleurs » fait taire le geste.
func TestBackupActions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := time.Now()
	must(t, st.SyncTargets(ctx, "db1", []Target{
		{ID: "db1/host", Kind: KindHost, Name: "db1", Source: "host:db1"},
		{ID: "db1/container:pgnone", Kind: KindContainer, Name: "pgnone", Image: "postgres:16", State: "running", CoolifyUUID: "pgnone", CoolifyName: "compta", CoolifyKind: "database"},
		{ID: "db1/container:pgold", Kind: KindContainer, Name: "pgold", Image: "mariadb:11", State: "running", CoolifyUUID: "pgold", CoolifyName: "boutique", CoolifyKind: "database"},
		{ID: "db1/container:pgok", Kind: KindContainer, Name: "pgok", Image: "postgres:16", State: "running", CoolifyUUID: "pgok", CoolifyName: "blog", CoolifyKind: "database"},
		{ID: "db1/container:pgunknown", Kind: KindContainer, Name: "pgunknown", Image: "postgres:16", State: "running", CoolifyUUID: "pgunknown", CoolifyName: "ancien", CoolifyKind: "database"},
		{ID: "db1/container:pgnoruns", Kind: KindContainer, Name: "pgnoruns", Image: "postgres:16", State: "running", CoolifyUUID: "pgnoruns", CoolifyName: "wiki", CoolifyKind: "database"},
		{ID: "db1/container:pgnew", Kind: KindContainer, Name: "pgnew", Image: "postgres:16", State: "running", CoolifyUUID: "pgnew", CoolifyName: "neuve", CoolifyKind: "database"},
		{ID: "db1/container:pgfail", Kind: KindContainer, Name: "pgfail", Image: "mongo:7", State: "running", CoolifyUUID: "pgfail", CoolifyName: "suivi", CoolifyKind: "database"},
		{ID: "db1/container:cache", Kind: KindContainer, Name: "cache", Image: "redis:7", State: "running", CoolifyUUID: "cache", CoolifyName: "cache", CoolifyKind: "database"},
	}, ""))
	must(t, st.SaveCoolifyResources(ctx, []CoolifyResource{
		{UUID: "pgnone", Name: "compta", Kind: "database", Backup: &CoolifyBackup{}},
		{UUID: "pgold", Name: "boutique", Kind: "database", Backup: &CoolifyBackup{Scheduled: 1, LastSuccess: now.Add(-9*24*time.Hour - time.Hour)}},
		{UUID: "pgok", Name: "blog", Kind: "database", Backup: &CoolifyBackup{Scheduled: 1, LastSuccess: now.Add(-20 * time.Hour)}},
		{UUID: "pgunknown", Name: "ancien", Kind: "database"},                                                  // Coolify plus ancien : rien n'est su
		{UUID: "pgnoruns", Name: "wiki", Kind: "database", Backup: &CoolifyBackup{Scheduled: 1, NoRuns: true}}, // exécutions non rendues : rien n'est su
		{UUID: "pgnew", Name: "neuve", Kind: "database", Backup: &CoolifyBackup{Scheduled: 1}},
		{UUID: "pgfail", Name: "suivi", Kind: "database", Backup: &CoolifyBackup{Scheduled: 1, Runs: 4}},
		{UUID: "cache", Name: "cache", Kind: "database", Backup: &CoolifyBackup{}},
	}))
	none := &report.Backup{}
	must(t, st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "16.4", Package: "postgresql-16", Source: "postgresql-16", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:5432"}, Backup: none},
		{Name: "mariadb", Version: "10.11.6", Package: "mariadb-server", Source: "mariadb", Ecosystem: "Debian:12", State: "running", Backup: &report.Backup{Found: true, Tool: "mysqldump", File: "/etc/cron.d/sauvegarde"}},
		{Name: "mongodb", Version: "7.0.12", Package: "mongodb-org-server", Source: "mongodb-org-server", Ecosystem: "Debian:12", State: "stopped", Backup: none},
		{Name: "redis", Version: "7.0.15", Package: "redis-server", Source: "redis", Ecosystem: "Debian:12", State: "running", Backup: none}, // non couvert : nettoyé
	}))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var got []Action
	for _, a := range plan.Actions {
		if a.Kind == ActBackup {
			got = append(got, a)
		}
	}
	want := map[string]string{
		"Sauvegarder PostgreSQL 16 sur db1 (aucune sauvegarde trouvée)":  "ni pgBackRest, wal-g, barman, ni pg_dump planifié",
		"Sauvegarder PostgreSQL compta (aucune)":                         "Sauvegarde planifiée dans Coolify : aucune.",
		"Sauvegarder PostgreSQL neuve (aucune exécution encore)":         "onglet Backups",
		"Sauvegarder MongoDB suivi (jamais réussie)":                     "onglet Backups",
		"Sauvegarder MariaDB boutique (dernière réussie il y a 9 jours)": "onglet Backups",
	}
	if len(got) != len(want) {
		t.Fatalf("gestes de sauvegarde : %v", titles(got))
	}
	for _, a := range got {
		w, ok := want[a.Title]
		steps := strings.Join(a.Steps, " | ")
		if !ok || !strings.Contains(steps, w) || !strings.Contains(steps, "« sauvegardée ailleurs »") {
			t.Errorf("%q : %s", a.Title, steps)
		}
		if a.Urgent || a.Priority != prioBackup || a.Command != "" || strings.Contains(a.Title, "aucune sauvegarde)") {
			t.Errorf("%q : urgent %v, priorité %d, commande %q", a.Title, a.Urgent, a.Priority, a.Command)
		}
	}
	if plan.Urgent != 0 {
		t.Errorf("une base sans sauvegarde n'est jamais urgente : %d", plan.Urgent)
	}

	// « Sauvegardée ailleurs » : le geste sort des comptes et le reste, tour après tour.
	var host Action
	for _, a := range got {
		if strings.Contains(a.Title, "sur db1") {
			host = a
		}
	}
	if _, err := st.SetActionDecision(ctx, host.ID, StatusAccepted, NoteBackedUpElsewhere, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		plan, err = st.Actions(ctx, "", "")
		must(t, err)
		for _, a := range plan.Actions {
			if a.ID == host.ID && (!a.Decided() || a.Decision.Note != NoteBackedUpElsewhere) {
				t.Errorf("décision : %+v", a.Decision)
			}
		}
		if plan.Decided != 1 {
			t.Errorf("décidés : %d", plan.Decided)
		}
		must(t, st.ReplaceServices(ctx, "db1/host", []report.Service{
			{Name: "postgresql", Version: "16.4", Package: "postgresql-16", Source: "postgresql-16", Ecosystem: "Debian:12", State: "running", Listen: []string{"127.0.0.1:5432"}, Backup: none},
		}))
	}

	// Une sauvegarde trouvée au tour suivant : le geste disparaît.
	must(t, st.ReplaceServices(ctx, "db1/host", []report.Service{
		{Name: "postgresql", Version: "16.4", Package: "postgresql-16", Source: "postgresql-16", Ecosystem: "Debian:12", State: "running", Backup: &report.Backup{Found: true, Tool: "pgbackrest", File: "/etc/pgbackrest.conf"}},
	}))
	plan, err = st.Actions(ctx, "", "")
	must(t, err)
	for _, a := range plan.Actions {
		if a.ID == host.ID {
			t.Errorf("base sauvegardée : %q", a.Title)
		}
	}
}
