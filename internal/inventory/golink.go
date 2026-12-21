package inventory

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
)

// Limites de l'analyse des binaires Go.
const (
	maxBinarySize  = 512 << 20 // au-delà, le binaire n'est pas analysé
	maxLinkedPaths = 3000      // packages conservés par module
)

// GoLinked donne, pour chaque module d'un binaire Go ("stdlib" pour la bibliothèque
// standard), les packages dont du code figure dans l'exécutable. Un package absent de la
// liste n'a pas été importé : son code vulnérable ne peut pas s'exécuter. Présent, il peut
// ne jamais être appelé : l'analyse s'arrête au package, pas à la fonction (govulncheck
// va plus loin).
func GoLinked(ra io.ReaderAt) (map[string][]string, error) {
	bi, err := buildinfo.Read(ra)
	if err != nil {
		return nil, err
	}
	return goLinked(ra, bi)
}

func goLinked(ra io.ReaderAt, bi *buildinfo.BuildInfo) (map[string][]string, error) {
	f, err := elf.NewFile(ra)
	if err != nil {
		return nil, err
	}
	sec := f.Section(".gopclntab")
	text := f.Section(".text")
	if sec == nil || text == nil {
		return nil, errors.New("pas de table gopclntab")
	}
	pcln, err := sec.Data()
	if err != nil {
		return nil, err
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(pcln, text.Addr))
	if err != nil {
		return nil, err
	}
	modules := []string{}
	if bi.Main.Path != "" {
		modules = append(modules, bi.Main.Path)
	}
	for _, d := range bi.Deps {
		modules = append(modules, d.Path)
	}
	// Les préfixes les plus longs d'abord, pour que « x/net/http2 » aille au module « x/net ».
	slices.SortFunc(modules, func(a, b string) int { return len(b) - len(a) })

	seen := map[string]bool{}
	out := map[string][]string{}
	for i := range tab.Funcs {
		pkg := funcPackage(tab.Funcs[i].Name)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		mod := moduleOf(pkg, modules)
		if len(out[mod]) < maxLinkedPaths {
			out[mod] = append(out[mod], pkg)
		}
	}
	for _, v := range out {
		slices.Sort(v)
	}
	return out, nil
}

// funcPackage extrait l'import path d'un symbole Go ("net/http.(*Server).Serve" → "net/http").
func funcPackage(sym string) string {
	if i := strings.IndexAny(sym, "[("); i >= 0 {
		// Le nom d'un type générique ou d'un récepteur peut contenir des « / » et des « . ».
		j := strings.LastIndex(sym[:i], ".")
		if j < 0 {
			return ""
		}
		sym = sym[:j+1]
	}
	slash := strings.LastIndex(sym, "/")
	dot := strings.Index(sym[slash+1:], ".")
	if dot < 0 {
		return ""
	}
	pkg := sym[:slash+1+dot]
	return strings.ReplaceAll(pkg, "%2e", ".")
}

func moduleOf(pkg string, modules []string) string {
	for _, m := range modules {
		if pkg == m || strings.HasPrefix(pkg, m+"/") {
			return m
		}
	}
	if first, _, _ := strings.Cut(pkg, "/"); !strings.Contains(first, ".") {
		return "stdlib"
	}
	return pkg
}

// opener ouvre un fichier de la source analysée (l'hôte ou une image).
type opener func(path string) (io.ReaderAt, func(), error)

// annotateGo renseigne, pour les paquets Go issus d'un binaire, les packages liés.
// Les binaires illisibles ou trop gros laissent le paquet sans information (Reach faux).
//
// Elle repère aussi le module principal du binaire (Main). Sa pseudo-version « 0.0.0-… » dit
// qu'aucune étiquette n'était atteignable à la construction (copie sans historique) : ce n'est
// pas sa version, notée inconnue comme « (devel) » (issue 39). Celle d'une dépendance, elle, est
// une vraie version et reste comparée.
func annotateGo(pkgs []Package, open opener) {
	cache := map[string]*goBinary{}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Ecosystem != "Go" || p.Location == "" || isGoModule(p.Location) {
			continue
		}
		b, ok := cache[p.Location]
		if !ok {
			b = analyzeBinary(p.Location, open)
			cache[p.Location] = b
		}
		if b == nil {
			continue
		}
		b.markMain(p)
		if b.linked == nil {
			continue
		}
		p.Reach = true
		p.Linked = b.linked[p.Name]
	}
}

// goBinary : ce qu'Argonis lit d'un binaire Go : son module principal, et les packages liés de
// chaque module (nil : table des symboles illisible).
type goBinary struct {
	main   string
	linked map[string][]string
}

// markMain note le module principal du binaire, et sa pseudo-version sans étiquette inconnue.
func (b *goBinary) markMain(p *Package) {
	if b.main == "" || p.Name != b.main {
		return
	}
	p.Main = true
	if strings.HasPrefix(p.Version, "0.0.0-") {
		p.Version = relevance.GoDevel
	}
}

func isGoModule(loc string) bool {
	switch filepath.Base(loc) {
	case "go.mod", "go.sum", "go.work", "modules.txt":
		return true
	}
	return false
}

func analyzeBinary(path string, open opener) *goBinary {
	ra, closeFn, err := open(path)
	if err != nil {
		return nil
	}
	defer closeFn()
	bi, err := buildinfo.Read(ra)
	if err != nil {
		return nil
	}
	b := &goBinary{main: bi.Main.Path}
	if linked, err := goLinked(ra, bi); err == nil {
		b.linked = linked
	}
	return b
}

// hostOpener ouvre les fichiers de l'hôte monté en root.
func hostOpener(root string) opener {
	return func(path string) (io.ReaderAt, func(), error) {
		f, err := os.Open(filepath.Join(root, filepath.FromSlash(path)))
		if err != nil {
			return nil, nil, err
		}
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() > maxBinarySize {
			return nil, nil, errors.Join(errors.New("fichier non analysable"), f.Close())
		}
		return f, func() { _ = f.Close() }, nil
	}
}

// fsOpener ouvre les fichiers d'une image.
func fsOpener(fsys fs.FS) opener {
	return func(path string) (io.ReaderAt, func(), error) {
		f, err := fsys.Open(strings.TrimPrefix(path, "/"))
		if err != nil {
			return nil, nil, err
		}
		if ra, ok := f.(io.ReaderAt); ok {
			return ra, func() { _ = f.Close() }, nil
		}
		defer func() { _ = f.Close() }() // lecture seule
		b, err := io.ReadAll(io.LimitReader(f, maxBinarySize+1))
		if err != nil || len(b) > maxBinarySize {
			return nil, nil, errors.New("fichier non analysable")
		}
		return bytes.NewReader(b), func() {}, nil
	}
}
