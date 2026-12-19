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
		if j := strings.LastIndex(sym[:i], "."); j >= 0 {
			sym = sym[:j+1]
		} else {
			return ""
		}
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
func annotateGo(pkgs []Package, open opener) {
	cache := map[string]map[string][]string{}
	for i := range pkgs {
		p := &pkgs[i]
		if p.Ecosystem != "Go" || p.Location == "" || isGoModule(p.Location) {
			continue
		}
		linked, ok := cache[p.Location]
		if !ok {
			linked = analyzeBinary(p.Location, open)
			cache[p.Location] = linked
		}
		if linked == nil {
			continue
		}
		p.Reach = true
		p.Linked = linked[p.Name]
	}
}

func isGoModule(loc string) bool {
	switch filepath.Base(loc) {
	case "go.mod", "go.sum", "go.work", "modules.txt":
		return true
	}
	return false
}

func analyzeBinary(path string, open opener) map[string][]string {
	ra, closeFn, err := open(path)
	if err != nil {
		return nil
	}
	defer closeFn()
	out, err := GoLinked(ra)
	if err != nil {
		return nil
	}
	return out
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
