package intrusion

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sync"

	"github.com/LightInn/argonis/internal/rootfs"
)

// RootReader lit les fichiers d'une machine sous sa racine vue de l'hôte (/proc/<pid>/root d'un
// conteneur), par rootfs : les liens se résolvent dans la machine, jamais vers l'hôte ; seul un
// fichier normal s'ouvre, sans bloquer ; la taille lue est bornée ; chaque opération a un délai.
// La racine s'ouvre au premier besoin ; Close la ferme, à la fin du passage.
type RootReader struct {
	Dir string

	once sync.Once
	rt   *rootfs.Root
	err  error
}

func (r *RootReader) root() (*rootfs.Root, error) {
	r.once.Do(func() { r.rt, r.err = rootfs.Open(r.Dir) })
	return r.rt, r.err
}

// Close ferme la racine, si elle a été ouverte.
func (r *RootReader) Close() error {
	if r.rt == nil {
		return nil
	}
	return r.rt.Close()
}

// rootErr traduit une erreur de rootfs en erreur commune des Reader. Une boucle se teste avant
// l'absence : pour rootfs, elle vaut aussi fs.ErrNotExist.
func rootErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rootfs.ErrLoop):
		return fmt.Errorf("%w (%w)", ErrLinkLoop, err)
	case errors.Is(err, fs.ErrNotExist):
		return ErrNotExist
	case errors.Is(err, fs.ErrInvalid):
		return ErrIsDir
	case errors.Is(err, rootfs.ErrNotRegular):
		return ErrNotRegular
	case errors.Is(err, rootfs.ErrTooLarge):
		return fmt.Errorf("%w (%w)", ErrTooLarge, err)
	}
	return err
}

// Stat décrit un fichier de la machine, liens suivis dans la machine.
func (r *RootReader) Stat(_ context.Context, path string) (FileInfo, error) {
	rt, err := r.root()
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := rt.Stat(path)
	if err != nil {
		return FileInfo{}, rootErr(err)
	}
	return FileInfo{Size: fi.Size(), ModTime: fi.ModTime(), IsDir: fi.IsDir()}, nil
}

// Read lit un fichier normal d'au plus limit octets, sinon ErrTooLarge.
func (r *RootReader) Read(_ context.Context, path string, limit int64) ([]byte, error) {
	rt, err := r.root()
	if err != nil {
		return nil, err
	}
	b, err := rt.ReadFile(path, limit)
	return b, rootErr(err)
}

// Tail : rootfs ne lit pas une fin de fichier ; l'Env lit alors le fichier entier, borné.
func (*RootReader) Tail(context.Context, string, int64) ([]byte, error) {
	return nil, ErrUnsupported
}

// List renvoie les noms d'un dossier, triés.
func (r *RootReader) List(_ context.Context, dir string) ([]string, error) {
	rt, err := r.root()
	if err != nil {
		return nil, err
	}
	ents, err := rt.ReadDir(dir)
	if err != nil {
		return nil, rootErr(err)
	}
	out := make([]string, len(ents))
	for i, e := range ents {
		out[i] = e.Name()
	}
	return out, nil
}
