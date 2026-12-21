package intrusion

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// LocalReader lit les fichiers de la machine où tourne le collecteur. Root (vide : /) permet de
// pointer ailleurs, par exemple sur un système monté.
type LocalReader struct{ Root string }

func (l LocalReader) resolve(path string) (string, error) {
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return "", ErrNotExist
		}
	}
	return filepath.Join(l.Root, "/"+path), nil
}

func mapErr(err error) error {
	switch {
	case errors.Is(err, syscall.ELOOP):
		return fmt.Errorf("%w (%w)", ErrLinkLoop, err)
	case errors.Is(err, fs.ErrNotExist):
		return ErrNotExist
	}
	return err
}

// openRegular ouvre sans jamais bloquer (O_NONBLOCK : une FIFO posée par n'importe quel
// utilisateur ferait attendre l'ouverture pour toujours) et ne rend qu'un fichier normal.
func openRegular(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, mapErr(err)
	}
	fi, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	switch {
	case fi.IsDir():
		return nil, errors.Join(ErrIsDir, f.Close())
	case !fi.Mode().IsRegular():
		return nil, errors.Join(ErrNotRegular, f.Close())
	}
	return f, nil
}

// Stat décrit un fichier de la machine.
func (l LocalReader) Stat(_ context.Context, path string) (FileInfo, error) {
	p, err := l.resolve(path)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Stat(p)
	if err != nil {
		return FileInfo{}, mapErr(err)
	}
	return FileInfo{Size: fi.Size(), ModTime: fi.ModTime(), IsDir: fi.IsDir()}, nil
}

// Read lit au plus limit+1 octets : jamais le fichier entier s'il est gros.
func (l LocalReader) Read(_ context.Context, path string, limit int64) ([]byte, error) {
	p, err := l.resolve(path)
	if err != nil {
		return nil, err
	}
	f, err := openRegular(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // lecture seule : la fermeture n'a rien à signaler
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Tail lit la fin d'un fichier, au plus limit octets.
func (l LocalReader) Tail(_ context.Context, path string, limit int64) ([]byte, error) {
	p, err := l.resolve(path)
	if err != nil {
		return nil, err
	}
	f, err := openRegular(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // lecture seule : la fermeture n'a rien à signaler
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > limit {
		if _, err := f.Seek(fi.Size()-limit, io.SeekStart); err != nil {
			return nil, err
		}
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// List renvoie les noms d'un dossier de la machine, triés.
func (l LocalReader) List(_ context.Context, dir string) ([]string, error) {
	p, err := l.resolve(dir)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(p) // déjà trié
	if err != nil {
		return nil, mapErr(err)
	}
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.Name()
	}
	return out, nil
}
