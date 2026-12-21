package services

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// finishes : f rend la main avant le délai (une FIFO ne suspend pas le collecteur).
func finishes(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s : bloqué sur une FIFO", what)
	}
}

// La racine d'un invité vue de l'hôte est à lui : une FIFO posée à la place de postgresql.conf ou
// d'une tâche cron ne bloque pas la lecture, et un lien absolu vers un fichier de l'hôte n'en
// fait pas lire un.
func TestGuestRootTraps(t *testing.T) {
	base := t.TempDir()
	inst := filepath.Join(base, "invite")
	must(t, os.MkdirAll(filepath.Join(inst, "etc/postgresql/15/main"), 0o755))
	must(t, os.MkdirAll(filepath.Join(inst, "etc/cron.d"), 0o755))
	if err := syscall.Mkfifo(filepath.Join(inst, "etc/postgresql/15/main/postgresql.conf"), 0o644); err != nil {
		t.Skip("pas de FIFO ici :", err)
	}
	must(t, syscall.Mkfifo(filepath.Join(inst, "etc/cron.d/piege"), 0o644))
	finishes(t, "ReadConfig", func() { ReadConfig(inst, report.Service{Name: idPostgreSQL, Version: "15.8"}, nil) })
	finishes(t, "FindBackups", func() { FindBackups(inst, nil, time.Now()) })

	// Un fichier de l'hôte que l'invité désigne par un lien absolu.
	must(t, os.WriteFile(filepath.Join(base, "redis.conf"), []byte("protected-mode no\n"), 0o644))
	must(t, os.MkdirAll(filepath.Join(inst, "etc/redis"), 0o755))
	must(t, os.Symlink(filepath.Join(base, "redis.conf"), filepath.Join(inst, "etc/redis/redis.conf")))
	if c := ReadConfig(inst, report.Service{Name: idRedis}, nil); c != nil {
		t.Errorf("fichier de l'hôte lu par un lien de l'invité : %+v", c)
	}
	must(t, os.WriteFile(filepath.Join(base, "crontab"), []byte("0 3 * * * root pg_dumpall > /dev/null\n"), 0o644))
	must(t, os.Symlink(filepath.Join(base, "crontab"), filepath.Join(inst, "etc/cron.d/lien")))
	if bk := FindBackups(inst, nil, time.Now()); bk.For(report.Service{Name: idPostgreSQL}) != nil && bk.For(report.Service{Name: idPostgreSQL}).Found {
		t.Errorf("sauvegarde lue sur l'hôte : %+v", bk.For(report.Service{Name: idPostgreSQL}))
	}
}
