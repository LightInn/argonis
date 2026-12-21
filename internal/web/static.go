package web

import (
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
)

// Les fichiers statiques texte (CSS, JS, icône) ne sont embarqués que compressés (.gz, écrits
// par go generate : gzgen) : 250 Ko de moins dans le binaire, et rien à compresser à chaque
// requête. Ils sont servis tels quels à un navigateur qui accepte gzip (tous), décompressés à
// la volée sinon. Les autres (polices déjà compressées, images) le sont comme avant.
// TestStaticGzipUpToDate vérifie que chaque .gz redonne sa source.

//go:generate go run ./gzgen

//go:embed static/*.gz static/*.png static/*.svg static/fonts
var staticFS embed.FS

// gzTypes : les fichiers servis compressés, et leur type, celui que donnait http.FileServer.
var gzTypes = map[string]string{
	".css": "text/css; charset=utf-8",
	".js":  "text/javascript; charset=utf-8",
	".ico": "image/vnd.microsoft.icon",
}

type gzFile struct {
	data       []byte
	ctype, tag string
}

// gzFiles : les fichiers compressés, lus une fois, à la première demande.
var gzFiles = sync.OnceValue(func() map[string]gzFile {
	out := map[string]gzFile{}
	entries, _ := fs.ReadDir(staticFS, "static")
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".gz")
		if !ok {
			continue
		}
		b, err := staticFS.ReadFile("static/" + e.Name())
		if err != nil {
			continue
		}
		sum := sha256.Sum256(b)
		out[name] = gzFile{data: b, ctype: gzTypes[path.Ext(name)], tag: `"` + hex.EncodeToString(sum[:12]) + `"`}
	}
	return out
})

// staticHandler sert /static/ (préfixe déjà retiré) : les fichiers compressés, puis les autres.
func staticHandler() http.Handler {
	sub, _ := fs.Sub(staticFS, "static")
	files := http.FileServerFS(sub)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := gzFiles()[strings.TrimPrefix(r.URL.Path, "/")]; ok {
			serveGz(w, r, f)
			return
		}
		files.ServeHTTP(w, r)
	})
}

func serveGz(w http.ResponseWriter, r *http.Request, f gzFile) {
	h := w.Header()
	h.Set("Content-Type", f.ctype)
	h.Set("ETag", f.tag)
	h.Add("Vary", "Accept-Encoding")
	if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, f.tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if acceptsGzip(r) {
		h.Set("Content-Encoding", "gzip")
		h.Set("Content-Length", strconv.Itoa(len(f.data)))
		_, _ = w.Write(f.data)
		return
	}
	zr, err := gzip.NewReader(strings.NewReader(string(f.data)))
	if err != nil {
		http.Error(w, "erreur interne", http.StatusInternalServerError)
		return
	}
	_, _ = io.Copy(w, io.LimitReader(zr, maxStatic)) // nos fichiers, mais bornés quand même
}

// maxStatic borne un fichier statique décompressé (le plus gros fait moins de 100 Ko).
const maxStatic = 4 << 20
