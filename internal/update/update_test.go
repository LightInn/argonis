package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		cur, latest string
		want        bool
	}{
		{"v0.2.0", "v0.2.1", true},
		{"0.2.1", "v0.2.1", false},
		{"v0.3.0", "v0.2.9", false},
		{"0.2.1-local", "v0.2.1", true},
		{"dev", "v0.1.0", true},
		{"v0.9.0", "v0.10.0", true},
		{"v1.0.0", "nimportequoi", false},
	} {
		if got := Newer(c.cur, c.latest); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.cur, c.latest, got)
		}
	}
}

func fakeRelease(t *testing.T, bin string, corrupt bool) (*Client, Release) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	dir := "argonis_v9.9.9_linux_" + runtime.GOARCH
	_ = tw.WriteHeader(&tar.Header{Name: dir + "/argonis", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(bin))
	_ = tw.Close()
	_ = gz.Close()
	sum := sha256.Sum256(buf.Bytes())
	hexsum := hex.EncodeToString(sum[:])
	if corrupt {
		hexsum = hexsum[:len(hexsum)-1] + "0"
	}
	name := dir + ".tar.gz"
	mux := http.NewServeMux()
	mux.HandleFunc("/archive", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(buf.Bytes())
	})
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprintf(w, "%s  %s\n", hexsum, name) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Client{Token: "tok", HTTP: srv.Client()}, Release{Tag: "v9.9.9", Assets: map[string]string{name: srv.URL + "/archive", "SHA256SUMS": srv.URL + "/sums"}}
}

func TestDownloadAndInstall(t *testing.T) {
	c, rel := fakeRelease(t, "#!/bin/sh\necho nouveau\n", false)
	dir := t.TempDir()
	bin, err := c.Download(context.Background(), rel, dir)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "argonis")
	if err := os.WriteFile(target, []byte("ancien"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Install(bin, target); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "#!/bin/sh\necho nouveau\n" {
		t.Fatalf("contenu: %q", b)
	}
	if _, err := os.Stat(target + ".new"); err == nil {
		t.Error("fichier temporaire oublié")
	}
}

func TestBadChecksumRefused(t *testing.T) {
	c, rel := fakeRelease(t, "x", true)
	if _, err := c.Download(context.Background(), rel, t.TempDir()); err == nil {
		t.Fatal("une somme invalide doit être refusée")
	}
}

// Un processus dont le binaire a été remplacé (mise à jour sans redémarrage) est repéré.
func TestStale(t *testing.T) {
	if Stale("self") {
		t.Fatal("le binaire des tests n'a pas été remplacé")
	}
	src, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep absent")
	}
	bin := filepath.Join(t.TempDir(), "sleep")
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), bin, "30")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := strconv.Itoa(cmd.Process.Pid)
	// Start revient quand l'exécution a commencé, mais le noyau peut encore montrer un instant
	// l'image du parent dans /proc/<pid>/exe (constaté sous charge). Remplacé avant d'y être
	// visible, le binaire ne paraissait pas remplacé : on attend que le fils tourne sur bin.
	resolved, err := filepath.EvalSymlinks(bin)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if exe, _ := os.Readlink("/proc/" + pid + "/exe"); exe == resolved {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("le processus de test ne tourne pas sur sa copie de sleep")
		}
	}
	if Stale(pid) {
		t.Fatal("binaire en place pris pour remplacé")
	}
	if err := Install(src, bin); err != nil { // remplacement atomique, comme argonis update
		t.Fatal(err)
	}
	if !Stale(pid) {
		t.Fatal("binaire remplacé non repéré")
	}
}
