package services

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// backupRoot : une racine avec ces fichiers (chemin → contenu), datés de mtime s'il est donné.
func backupRoot(t *testing.T, files map[string]string, mtime map[string]time.Time) string {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	for p, c := range files {
		f := filepath.Join(root, p)
		must(os.MkdirAll(filepath.Dir(f), 0o755))
		must(os.WriteFile(f, []byte(c), 0o644))
		if m, ok := mtime[p]; ok {
			must(os.Chtimes(f, m, m))
		}
	}
	return root
}

func TestFindBackups(t *testing.T) {
	now := time.Now()
	pg := report.Service{Name: idPostgreSQL, Version: "16.4"}
	my := report.Service{Name: idMariaDB, Version: "10.11.6"}
	mongo := report.Service{Name: idMongoDB, Version: "7.0.12"}
	cases := []struct {
		name    string
		files   map[string]string
		mtime   map[string]time.Time
		links   map[string]string // liens symboliques : chemin → cible (systemctl enable, mask)
		configs []string
		want    map[string]*report.Backup // service → sauvegarde attendue (nil : Found faux)
	}{
		{
			name:  "rien",
			files: map[string]string{"etc/crontab": "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"},
		},
		{
			name:  "pg_dump en cron",
			files: map[string]string{"etc/cron.d/pg": "# sauvegarde\n0 2 * * * postgres /usr/bin/pg_dump -Fc app > /srv/app.dump\n"},
			want:  map[string]*report.Backup{idPostgreSQL: {Found: true, Tool: "pg_dump", File: "/etc/cron.d/pg"}},
		},
		{
			name:  "ligne commentée",
			files: map[string]string{"etc/cron.d/pg": "#0 2 * * * postgres pg_dump app\n"},
		},
		{
			name: "script appelé par cron.daily",
			files: map[string]string{
				"etc/cron.daily/sauvegarde": "#!/bin/sh\n/usr/local/bin/save.sh --all\n",
				"usr/local/bin/save.sh":     "#!/bin/sh\nmysqldump --all-databases | gzip > /srv/all.sql.gz\n",
			},
			want: map[string]*report.Backup{idMariaDB: {Found: true, Tool: "mysqldump", File: "/usr/local/bin/save.sh"}},
		},
		{
			name: "un binaire appelé ne se lit pas",
			files: map[string]string{
				"etc/cron.d/x":        "0 2 * * * root /usr/local/bin/outil\n",
				"usr/local/bin/outil": "\x7fELF pg_dump mysqldump\n",
			},
		},
		{
			name: "minuteur systemd",
			files: map[string]string{
				"etc/systemd/system/dump.timer":                     "[Timer]\nOnCalendar=daily\nUnit=dbdump.service\n",
				"etc/systemd/system/dbdump.service":                 "[Service]\nExecStart=/usr/bin/mongodump --archive=/srv/m.archive\n",
				"etc/systemd/system/timers.target.wants/dump.timer": "", // systemctl enable
			},
			want: map[string]*report.Backup{idMongoDB: {Found: true, Tool: "mongodump", File: "/etc/systemd/system/dbdump.service"}},
		},
		{
			name: "minuteur écrit mais jamais activé",
			files: map[string]string{
				"etc/systemd/system/dump.timer":     "[Timer]\nOnCalendar=daily\nUnit=dbdump.service\n",
				"etc/systemd/system/dbdump.service": "[Service]\nExecStart=/usr/bin/mongodump --archive=/srv/m.archive\n",
			},
		},
		{
			// postgresql-common (Debian, Ubuntu) livre ces modèles sur toute machine à PostgreSQL :
			// rien ne tourne tant que l'administrateur n'en active pas une instance.
			name: "minuteurs modèles de postgresql-common, non activés",
			files: map[string]string{
				"usr/lib/systemd/system/pg_basebackup@.timer":   "[Timer]\nOnCalendar=weekly\n",
				"usr/lib/systemd/system/pg_basebackup@.service": "[Service]\nExecStart=/usr/bin/pg_backupcluster %i basebackup\n",
				"usr/lib/systemd/system/pg_dump@.timer":         "[Timer]\nOnCalendar=weekly\n",
				"usr/lib/systemd/system/pg_dump@.service":       "[Service]\nExecStart=/usr/bin/pg_backupcluster %i dump\n",
				"usr/bin/pg_backupcluster":                      "#!/usr/bin/perl\nsystem 'pg_basebackup', '-D', $dir;\n",
			},
		},
		{
			// systemctl mask pointe l'unité de /etc vers /dev/null et laisse le lien .wants : rien ne tourne.
			name: "instance activée puis masquée",
			files: map[string]string{
				"usr/lib/systemd/system/pg_dump@.timer":   "[Timer]\nOnCalendar=weekly\n",
				"usr/lib/systemd/system/pg_dump@.service": "[Service]\nExecStart=/usr/bin/pg_backupcluster %i dump\n",
				"usr/bin/pg_backupcluster":                "#!/usr/bin/perl\nsystem 'pg_dump', '-Fc', $db;\n",
			},
			links: map[string]string{
				"etc/systemd/system/postgresql@13-main.service.wants/pg_dump@13-main.timer": "/usr/lib/systemd/system/pg_dump@.timer",
				"etc/systemd/system/pg_dump@13-main.timer":                                  "/dev/null",
			},
		},
		{
			name: "minuteur activé, service masqué",
			files: map[string]string{
				"etc/systemd/system/dump.timer":         "[Timer]\nOnCalendar=daily\nUnit=dbdump.service\n",
				"usr/lib/systemd/system/dbdump.service": "[Service]\nExecStart=/usr/bin/mongodump --archive=/srv/m.archive\n",
			},
			links: map[string]string{
				"etc/systemd/system/timers.target.wants/dump.timer": "/etc/systemd/system/dump.timer",
				"etc/systemd/system/dbdump.service":                 "/dev/null",
			},
		},
		{
			name: "instance activée d'un minuteur modèle",
			files: map[string]string{
				"usr/lib/systemd/system/pg_dump@.timer":                        "[Timer]\nOnCalendar=weekly\n",
				"usr/lib/systemd/system/pg_dump@.service":                      "[Service]\nExecStart=/usr/bin/pg_backupcluster %i dump\n",
				"usr/bin/pg_backupcluster":                                     "#!/usr/bin/perl\nsystem 'pg_dump', '-Fc', $db;\n",
				"etc/systemd/system/timers.target.wants/pg_dump@15-main.timer": "",
			},
			want: map[string]*report.Backup{idPostgreSQL: {Found: true, Tool: "pg_dump", File: "/usr/bin/pg_backupcluster"}},
		},
		{
			name:  "pgBackRest configuré",
			files: map[string]string{"etc/pgbackrest.conf": "[main]\npg1-path=/var/lib/postgresql/16/main\n"},
			want:  map[string]*report.Backup{idPostgreSQL: {Found: true, Tool: "pgbackrest", File: "/etc/pgbackrest.conf"}},
		},
		{
			name:    "archive_command vers wal-g",
			files:   map[string]string{"etc/postgresql/16/main/postgresql.conf": "archive_mode = on\narchive_command = 'wal-g wal-push %p'\n"},
			configs: []string{"/etc/postgresql/16/main/postgresql.conf"},
			want:    map[string]*report.Backup{idPostgreSQL: {Found: true, Tool: "wal-g", File: "/etc/postgresql/16/main/postgresql.conf"}},
		},
		{
			name:  "borgmatic avec crochet PostgreSQL",
			files: map[string]string{"etc/borgmatic/config.yaml": "repositories:\n  - path: ssh://b@x/./repo\npostgresql_databases:\n  - name: all\n"},
			want:  map[string]*report.Backup{idPostgreSQL: {Found: true, Tool: "borgmatic", File: "/etc/borgmatic/config.yaml"}},
		},
		{
			name:  "restic en cron : copie de fichiers, toutes les bases",
			files: map[string]string{"var/spool/cron/crontabs/root": "0 3 * * * restic backup /var/lib\n"},
			want: map[string]*report.Backup{
				idPostgreSQL: {Found: true, Tool: "restic", File: "/var/spool/cron/crontabs/root"},
				idMariaDB:    {Found: true, Tool: "restic", File: "/var/spool/cron/crontabs/root"},
				idMongoDB:    {Found: true, Tool: "restic", File: "/var/spool/cron/crontabs/root"},
			},
		},
		{
			name:  "dump récent dans /var/backups",
			files: map[string]string{"var/backups/postgres/app-2026-12-20.sql.gz": "x", "var/backups/dpkg.status.0": "x"},
			want:  map[string]*report.Backup{idPostgreSQL: {Found: true, Tool: ToolDump, File: "/var/backups/postgres/app-2026-12-20.sql.gz"}},
		},
		{
			name:  "dump trop ancien",
			files: map[string]string{"var/backups/postgres/app.sql.gz": "x"},
			mtime: map[string]time.Time{"var/backups/postgres/app.sql.gz": now.Add(-DumpFresh - time.Hour)},
		},
		{
			name:  "nom voisin d'un outil",
			files: map[string]string{"etc/cron.d/x": "0 2 * * * root /opt/pg_dumper-stats; /opt/my-restic-like\n"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := backupRoot(t, c.files, c.mtime)
			for p, target := range c.links {
				f := filepath.Join(root, p)
				if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, f); err != nil {
					t.Fatal(err)
				}
			}
			b := FindBackups(root, c.configs, now)
			for _, svc := range []report.Service{pg, my, mongo} {
				got := b.For(svc)
				want := c.want[svc.Name]
				if want == nil {
					want = &report.Backup{}
				}
				if got == nil || *got != *want {
					t.Errorf("%s : %+v, attendu %+v", svc.Name, got, want)
				}
			}
			if b.For(report.Service{Name: idRedis}) != nil {
				t.Error("Redis n'est pas couvert")
			}
		})
	}

	// Racine illisible (pas de /etc) : rien n'est dit, pas « aucune ».
	if got := FindBackups(t.TempDir(), nil, now).For(pg); got != nil {
		t.Errorf("racine vide : %+v", got)
	}

	// Ce qu'envoie un secondaire : outil inconnu et chemin étrange s'effacent, produit non couvert aussi.
	if got := CleanBackup(idPostgreSQL, &report.Backup{Found: true, Tool: "rm -rf", File: "/etc/x"}); got == nil || !got.Found || got.Tool != "" || got.File != "" {
		t.Errorf("outil inconnu : %+v", got)
	}
	if got := CleanBackup(idPostgreSQL, &report.Backup{Found: true, Tool: "pgbackrest", File: "../x"}); got == nil || got.Tool != "pgbackrest" || got.File != "" {
		t.Errorf("chemin relatif : %+v", got)
	}
	if CleanBackup(idRedis, &report.Backup{}) != nil {
		t.Error("Redis n'est pas couvert")
	}
}
