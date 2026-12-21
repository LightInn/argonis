package incus

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// fakeFile : une entrée de l'API des fichiers d'Incus. Comme Incus, un lien rend sa cible comme
// contenu, avec X-Incus-Type: symlink ; un dossier rend la liste de ses noms.
type fakeFile struct{ typ, body string }

func filesServer(t *testing.T, fs map[string]fakeFile) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "u.sock")
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/1.0/instances/web1/files", func(w http.ResponseWriter, r *http.Request) {
		f, ok := fs[r.URL.Query().Get("path")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Incus-Type", f.typ)
		w.Header().Set("Content-Length", strconv.Itoa(len(f.body)))
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(f.body))
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	c, err := New(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Debian et Alpine livrent /etc/os-release en lien relatif vers ../usr/lib/os-release : lu tel
// quel, le contenu serait « ../usr/lib/os-release » et la distribution resterait inconnue.
func TestFilesFollowLinks(t *testing.T) {
	c := filesServer(t, map[string]fakeFile{
		"/etc/os-release":                        {"symlink", "../usr/lib/os-release"},
		"/usr/lib/os-release":                    {"file", "ID=debian\nVERSION_ID=\"12\"\n"},
		"/var/spool/cron/crontabs":               {"symlink", "/etc/crontabs"},
		"/etc/crontabs":                          {"directory", `{"metadata":["root"]}`},
		"/etc/systemd/system/sshd.service":       {"symlink", "/lib/systemd/system/ssh.service"},
		"/lib/systemd/system/ssh.service":        {"file", "[Install]\nAlias=sshd.service\n"},
		"/etc/systemd/system/masque.service":     {"symlink", "/dev/null"},
		"/dev/null":                              {"file", ""},
		"/etc/boucle":                            {"symlink", "boucle2"},
		"/etc/boucle2":                           {"symlink", "/etc/boucle"},
		"/etc/sortie":                            {"symlink", "../../../../../usr/lib/os-release"},
		"/etc/vide":                              {"symlink", ""},
		"/etc/ssh/sshd_config.d/sauvegarde.conf": {"symlink", "../../absent"},
	})
	ctx := context.Background()
	in := Instance{Name: "web1"}
	const osr = "ID=debian\nVERSION_ID=\"12\"\n"
	if b, err := c.ReadFile(ctx, in, "/etc/os-release"); err != nil || string(b) != osr {
		t.Errorf("ReadFile : %q %v", b, err)
	}
	if b, err := c.ReadFileMax(ctx, in, "/etc/os-release", 1<<10); err != nil || string(b) != osr {
		t.Errorf("ReadFileMax : %q %v", b, err)
	}
	var buf bytes.Buffer
	if _, err := c.CopyFileMax(ctx, in, "/etc/os-release", &buf, 1<<10); err != nil || buf.String() != osr {
		t.Errorf("CopyFileMax : %q %v", buf.String(), err)
	}
	if st, err := c.StatFile(ctx, in, "/etc/os-release"); err != nil || st.Type != "file" || st.Size != int64(len(osr)) {
		t.Errorf("StatFile : %+v %v", st, err)
	}
	if l, err := c.ListDir(ctx, in, "/var/spool/cron/crontabs"); err != nil || len(l) != 1 || l[0] != "root" {
		t.Errorf("ListDir : %v %v", l, err)
	}
	if b, err := c.ReadFile(ctx, in, "/etc/systemd/system/sshd.service"); err != nil || !strings.Contains(string(b), "Alias=sshd.service") {
		t.Errorf("alias d'unité : %q %v", b, err)
	}
	// Une cible en « .. » s'arrête à la racine de l'instance, comme dans l'instance.
	if b, err := c.ReadFile(ctx, in, "/etc/sortie"); err != nil || string(b) != osr {
		t.Errorf("lien qui remonte : %q %v", b, err)
	}
	if _, err := c.StatFile(ctx, in, "/etc/systemd/system/masque.service"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("unité masquée (/dev/null) : %v", err)
	}
	if _, err := c.ReadFile(ctx, in, "/etc/boucle"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("boucle de liens : %v", err)
	}
	if _, err := c.ReadFile(ctx, in, "/etc/vide"); err == nil {
		t.Error("lien vide accepté")
	}
	if _, err := c.ReadFile(ctx, in, "/etc/ssh/sshd_config.d/sauvegarde.conf"); !errors.Is(err, ErrNotFound) {
		t.Errorf("lien cassé : %v", err)
	}
}
