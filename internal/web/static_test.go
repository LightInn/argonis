package web

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/store/storetest"
)

func gunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Chaque fichier texte de static/ n'est embarqué que compressé : son .gz doit redonner la source.
func TestStaticGzipUpToDate(t *testing.T) {
	entries, err := os.ReadDir("static")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if src, ok := strings.CutSuffix(name, ".gz"); ok {
			if _, err := os.Stat("static/" + src); err != nil {
				t.Errorf("%s sans source : go generate ./internal/web", name)
			}
			continue
		}
		if _, ok := gzTypes[path.Ext(name)]; !ok || e.IsDir() {
			continue
		}
		seen++
		src, err := os.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		gz, err := staticFS.ReadFile("static/" + name + ".gz")
		if err != nil || !bytes.Equal(gunzip(t, gz), src) {
			t.Errorf("static/%s.gz absent ou périmé : go generate ./internal/web", name)
		}
		if _, err := staticFS.ReadFile("static/" + name); err == nil {
			t.Errorf("static/%s embarqué en clair : seul son .gz doit l'être", name)
		}
	}
	if seen < 7 {
		t.Errorf("%d fichiers compressés seulement", seen)
	}
}

// Servis compressés à qui accepte gzip, en clair sinon, avec leur type, un ETag et 304.
func TestStaticServedCompressed(t *testing.T) {
	h := staticHandler()
	src, _ := os.ReadFile("static/style.css")
	req := func(p string, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, p, http.NoBody)
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := req("/style.css", "Accept-Encoding", "gzip, br")
	if w.Code != 200 || w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Content-Type") != "text/css; charset=utf-8" ||
		!bytes.Equal(gunzip(t, w.Body.Bytes()), src) {
		t.Errorf("gzip : %d %v", w.Code, w.Header())
	}
	tag := w.Header().Get("ETag")
	if w := req("/style.css"); w.Code != 200 || w.Header().Get("Content-Encoding") != "" || !bytes.Equal(w.Body.Bytes(), src) {
		t.Errorf("en clair : %d %v", w.Code, w.Header())
	}
	if w := req("/style.css", "If-None-Match", tag); w.Code != http.StatusNotModified || tag == "" {
		t.Errorf("revalidation : %d %q", w.Code, tag)
	}
	if w := req("/favicon.ico", "Accept-Encoding", "gzip"); w.Code != 200 || w.Header().Get("Content-Type") != "image/vnd.microsoft.icon" {
		t.Errorf("icône : %d %v", w.Code, w.Header())
	}
	if w := req("/app.js"); w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" || !strings.Contains(w.Body.String(), "htmx") {
		t.Errorf("app.js : %v", w.Header())
	}
	if w := req("/fonts/Geist-Regular.woff2"); w.Code != 200 || w.Header().Get("Content-Encoding") != "" {
		t.Errorf("police : %d %v", w.Code, w.Header())
	}
	if w := req("/nulle-part.js"); w.Code != http.StatusNotFound {
		t.Errorf("absent : %d", w.Code)
	}
}

// Par le routeur complet : la CSP et les en-têtes de sécurité restent, la compression du
// dashboard ne recompresse pas un fichier déjà compressé, et un client sans gzip reçoit le
// fichier en clair.
func TestStaticThroughHandler(t *testing.T) {
	srv, _ := New(storetest.Open(t), "", "test")
	h := srv.Handler()
	src, _ := os.ReadFile("static/app.js")
	for _, ae := range []string{"gzip, deflate, br", ""} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/static/app.js?v=test", http.NoBody)
		if ae != "" {
			r.Header.Set("Accept-Encoding", ae)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		hd := w.Header()
		body := w.Body.Bytes()
		if ae != "" {
			if hd.Get("Content-Encoding") != "gzip" {
				t.Fatalf("gzip : %v", hd)
			}
			body = gunzip(t, body)
		} else if hd.Get("Content-Encoding") != "" {
			t.Errorf("sans gzip : %v", hd)
		}
		if w.Code != 200 || !bytes.Equal(body, src) || hd.Values("Vary")[0] != "Accept-Encoding" ||
			!strings.Contains(hd.Get("Content-Security-Policy"), "script-src 'self'") || hd.Get("X-Content-Type-Options") != "nosniff" ||
			hd.Get("Cache-Control") != "public, max-age=3600" {
			t.Errorf("Accept-Encoding %q : %d %v", ae, w.Code, hd)
		}
	}
}
