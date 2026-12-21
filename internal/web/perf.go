package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// ---- Cache des pages rendues ----
//
// Les pages Projets, Failles, cible et faille ne dépendent que de l'instantané des
// constats (voir store/snapshot.go), de l'adresse demandée et de l'heure à la minute
// près (« il y a 3 min »). Une fois rendues, elles sont gardées telles quelles : revenir
// sur un onglet ne coûte plus de rendu, et le navigateur qui a déjà la page reçoit un
// 304 sans corps grâce à l'ETag. Le rendu html/template (réflexion) reste le poste le
// plus cher d'une page une fois les données en mémoire.

const pageCacheSize = 64

type renderedPage struct {
	etag string
	html []byte
	gz   []byte
}

type pageCache struct {
	mu    sync.Mutex
	pages map[string]*renderedPage
	order []string // ordre d'insertion, pour oublier les plus anciennes
}

func (c *pageCache) get(key string) *renderedPage {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pages[key]
}

func (c *pageCache) put(key string, p *renderedPage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pages == nil {
		c.pages = map[string]*renderedPage{}
	}
	if _, ok := c.pages[key]; !ok {
		c.order = append(c.order, key)
	}
	c.pages[key] = p
	for len(c.order) > pageCacheSize {
		delete(c.pages, c.order[0])
		c.order = c.order[1:]
	}
}

// pageKey renvoie la clé de cache de la requête, "" si le cache n'est pas utilisable.
func (s *Server) pageKey(r *http.Request) string {
	if !s.Store.Cached() {
		return "" // sans instantané gardé, la version coûterait un calcul complet
	}
	v, err := s.Store.SnapshotVersion(r.Context())
	if err != nil {
		return ""
	}
	// Les revérifications de gestes n'entrent pas dans la version des données : leur résumé
	// s'ajoute à la clé, une ligne revérifiée ne reste pas figée sur l'état d'avant.
	_, rechecked := s.rechecks(r.Context(), store.ScopeOf(r.Context()))
	role := ""
	if reader(r) { // une page de lecteur ne se sert jamais à l'administrateur, ni l'inverse
		role = "lecture:" + sessionFolder(r.Context())
	}
	return v + "|" + time.Now().Truncate(time.Minute).Format("1504") + "|" + rechecked + "|" + store.FolderScope(r.Context()) + "|" + store.LabelScope(r.Context()) + "|" + role + "|" + r.URL.RequestURI()
}

// serveCached répond depuis le cache si possible.
func (s *Server) serveCached(w http.ResponseWriter, r *http.Request, key string) bool {
	if key == "" {
		return false
	}
	p := s.cache.get(key)
	if p == nil {
		return false
	}
	writePage(w, r, p)
	return true
}

// renderCached rend un gabarit, le garde sous key et le sert.
func (s *Server) renderCached(w http.ResponseWriter, r *http.Request, key, page, name string, data any) {
	var buf bytes.Buffer
	if err := s.pages[page].ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("rendu", "page", page, "erreur", err)
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(buf.Bytes())
	p := &renderedPage{etag: `"` + hex.EncodeToString(sum[:12]) + `"`, html: buf.Bytes()}
	var gz bytes.Buffer
	zw := pooledGzip() // un compresseur neuf coûte environ 600 Ko : autant que la page
	zw.Reset(&gz)
	_, _ = zw.Write(p.html)
	_ = zw.Close()
	zw.Reset(io.Discard) // ne pas garder la page dans le pool
	gzPool.Put(zw)
	p.gz = gz.Bytes()
	if key != "" {
		s.cache.put(key, p)
	}
	writePage(w, r, p)
}

func writePage(w http.ResponseWriter, r *http.Request, p *renderedPage) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("ETag", p.etag)
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-cache") // le navigateur garde la page mais revalide à chaque visite
	}
	h.Add("Vary", "Accept-Encoding")
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, p.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		_, _ = w.Write(p.gz)
		return
	}
	_, _ = w.Write(p.html)
}

func acceptsGzip(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
}

// ---- Compression ----

var gzPool = sync.Pool{New: func() any { return newGzip() }}

// newGzip : BestSpeed est un niveau valide, NewWriterLevel ne peut pas échouer.
func newGzip() *gzip.Writer { w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed); return w }

func pooledGzip() *gzip.Writer {
	if w, ok := gzPool.Get().(*gzip.Writer); ok {
		return w
	}
	return newGzip()
}

// compress compresse les réponses texte (HTML, CSS, JS) pour les navigateurs qui
// l'acceptent : une liste de failles passe d'environ 100 Ko à 10 Ko, ce qui compte à
// travers un VPN.
func compress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !acceptsGzip(r) || r.Header.Get("Range") != "" {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipWriter{ResponseWriter: w}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

type gzipWriter struct {
	http.ResponseWriter

	zw      *gzip.Writer
	decided bool
}

func (g *gzipWriter) WriteHeader(code int) {
	if !g.decided {
		g.decided = true
		h := g.Header()
		ct := h.Get("Content-Type")
		if code == http.StatusOK && h.Get("Content-Encoding") == "" &&
			(strings.HasPrefix(ct, "text/") || strings.Contains(ct, "javascript") || strings.Contains(ct, "json")) {
			h.Del("Content-Length")
			h.Set("Content-Encoding", "gzip")
			h.Add("Vary", "Accept-Encoding")
			g.zw = pooledGzip()
			g.zw.Reset(g.ResponseWriter)
		}
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipWriter) Write(b []byte) (int, error) {
	if !g.decided {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(b))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.zw != nil {
		return g.zw.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

// Flush transmet ce qui est déjà écrit (réponses longues, flux).
func (g *gzipWriter) Flush() {
	if g.zw != nil {
		_ = g.zw.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipWriter) close() {
	if g.zw != nil {
		_ = g.zw.Close()
		gzPool.Put(g.zw)
	}
}
