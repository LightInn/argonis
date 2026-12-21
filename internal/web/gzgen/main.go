// Commande gzgen : écrit, à côté de chaque fichier texte de internal/web/static (CSS, JS, icône),
// sa version compressée (.gz), la seule que le binaire embarque (voir internal/web/static.go) :
// 250 Ko de moins. Un .gz qui redonne déjà sa source n'est pas réécrit (les octets de gzip
// changent d'une version de Go à l'autre) ; un .gz sans source est retiré.
package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

// compressed : les extensions servies compressées (static.go les connaît aussi).
var compressed = []string{".css", ".js", ".ico"}

func main() {
	root, err := os.OpenRoot("static")
	if err == nil {
		err = run(root)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gzgen :", err)
		os.Exit(1)
	}
}

func run(root *os.Root) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := update(root, e); err != nil {
			return err
		}
	}
	return nil
}

// update écrit le .gz d'une source, ou retire un .gz dont la source a disparu.
func update(root *os.Root, e fs.DirEntry) error {
	name := e.Name()
	if src, ok := strings.CutSuffix(name, ".gz"); ok {
		if _, err := root.Stat(src); errors.Is(err, fs.ErrNotExist) {
			return root.Remove(name)
		}
		return nil
	}
	if e.IsDir() || !wanted(name) {
		return nil
	}
	return write(root, name)
}

func wanted(name string) bool {
	for _, ext := range compressed {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func write(root *os.Root, name string) error {
	src, err := root.ReadFile(name)
	if err != nil {
		return err
	}
	if old, err := root.ReadFile(name + ".gz"); err == nil && sameContent(old, src) {
		return nil
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return err
	}
	if _, err := zw.Write(src); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return root.WriteFile(name+".gz", buf.Bytes(), 0o600)
}

// sameContent : gz redonne src.
func sameContent(gz, src []byte) bool {
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return false
	}
	got, err := io.ReadAll(r)
	return err == nil && bytes.Equal(got, src)
}
