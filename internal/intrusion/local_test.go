package intrusion

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLocalReader(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "etc/cron.d"), 0o755))
	must(os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0::/root:/bin/bash\n"), 0o644))
	must(os.WriteFile(filepath.Join(root, "etc/cron.d/b"), []byte("b"), 0o644))
	must(os.WriteFile(filepath.Join(root, "etc/cron.d/a"), []byte("a"), 0o644))
	must(os.WriteFile(filepath.Join(root, "log"), []byte(strings.Repeat("0123456789", 100)), 0o644))
	r := LocalReader{Root: root}
	ctx := context.Background()

	b, err := r.Read(ctx, "/etc/passwd", 1<<20)
	if err != nil || !strings.HasPrefix(string(b), "root:") {
		t.Fatalf("Read = %q, %v", b, err)
	}
	if _, err := r.Read(ctx, "/log", 100); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, attendu ErrTooLarge", err)
	}
	if _, err := r.Read(ctx, "/absent", 10); !errors.Is(err, ErrNotExist) {
		t.Fatalf("err = %v, attendu ErrNotExist", err)
	}
	tail, err := r.Tail(ctx, "/log", 15)
	if err != nil || string(tail) != "567890123456789" {
		t.Fatalf("Tail = %q, %v", tail, err)
	}
	names, err := r.List(ctx, "/etc/cron.d")
	if err != nil || strings.Join(names, ",") != "a,b" {
		t.Fatalf("List = %v, %v", names, err)
	}
	fi, err := r.Stat(ctx, "/etc/passwd")
	if err != nil || fi.Size != 28 || fi.IsDir || fi.ModTime.IsZero() {
		t.Fatalf("Stat = %+v, %v", fi, err)
	}
	if fi, _ := r.Stat(ctx, "/etc"); !fi.IsDir {
		t.Fatal("/etc doit être un dossier")
	}
	if _, err := r.Read(ctx, "/etc", 10); !errors.Is(err, ErrIsDir) {
		t.Fatalf("lecture d'un dossier : err = %v", err)
	}
	if _, err := r.Read(ctx, "../x", 10); !errors.Is(err, ErrNotExist) {
		t.Fatalf("remontée hors de la racine : err = %v", err)
	}
}
