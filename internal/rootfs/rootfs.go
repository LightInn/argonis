// Package rootfs lit les fichiers d'une machine sous sa racine, comme la machine les lirait,
// sans jamais en sortir ni s'y laisser bloquer.
//
// La racine peut être celle d'un invité vue de l'hôte (/proc/<pid>/root d'un conteneur Incus
// ou Proxmox) : son propriétaire, peut-être compromis, y pose ce qu'il veut. Trois gardes :
//   - les liens symboliques se résolvent sous la racine, à chaque élément du chemin. À travers
//     /proc/<pid>/root, le noyau résoudrait un lien absolu depuis la racine du lecteur, l'hôte :
//     /etc/x → /etc/shadow lirait celui de l'hôte. Ici /etc/shadow est celui de l'invité ;
//     « .. » s'arrête à sa racine, et os.Root refuse toute sortie qui resterait ;
//   - l'ouverture ne bloque pas (O_NONBLOCK) et seul un fichier normal se lit : une FIFO posée à
//     la place d'un fichier de configuration suspendrait le collecteur, /dev/zero ne finirait pas ;
//   - ReadFile borne la taille lue ;
//   - chaque opération a un délai (Timeout) : un système de fichiers qui ne répond pas (FUSE
//     monté par l'invité, où O_NONBLOCK ne vaut rien) ne retient pas le collecteur. Après un
//     dépassement, la racine est tenue pour bloquée et toute opération suivante échoue aussitôt
//     (ErrStuck) : le passage continue sans elle, au plus un fil d'exécution reste en attente.
package rootfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// maxLinks : liens symboliques suivis au plus pour un chemin.
const maxLinks = 16

// Erreurs propres à la lecture sous une racine.
var (
	// ErrNotRegular : ni fichier normal ni dossier (FIFO, périphérique, socket).
	ErrNotRegular = errors.New("ce n'est pas un fichier normal")
	// ErrTooLarge : le fichier dépasse la taille acceptée.
	ErrTooLarge = errors.New("fichier trop gros")
	// ErrLoop : plus de maxLinks liens à suivre (une boucle). L'erreur vaut aussi
	// fs.ErrNotExist : pour qui ne cherche qu'un fichier, il n'y en a pas.
	ErrLoop = errors.New("liens symboliques en boucle")
	// ErrStuck : le système de fichiers n'a pas répondu dans le délai.
	ErrStuck = errors.New("système de fichiers qui ne répond pas")
)

// Timeout : délai accordé à chaque opération (résolution, ouverture, lecture d'un bloc).
const Timeout = 10 * time.Second

// Root est la racine ouverte d'une machine.
type Root struct {
	rt      *os.Root
	timeout time.Duration
	stuck   atomic.Bool
}

// Open ouvre la racine dir (« / » pour l'hôte).
func Open(dir string) (*Root, error) {
	rt, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Root{rt: rt, timeout: Timeout}, nil
}

// Close ferme la racine.
func (r *Root) Close() error { return r.rt.Close() }

// call exécute f dans le délai de la racine. Au-delà, f est abandonnée (son fil d'exécution
// reste bloqué dans le noyau, son résultat est perdu) et la racine est tenue pour bloquée.
func call[T any](r *Root, f func() (T, error)) (T, error) {
	var zero T
	if r.stuck.Load() {
		return zero, ErrStuck
	}
	type result struct {
		v   T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		v, err := f()
		ch <- result{v, err}
	}()
	t := time.NewTimer(r.timeout)
	defer t.Stop()
	select {
	case res := <-ch:
		return res.v, res.err
	case <-t.C:
		r.stuck.Store(true)
		return zero, fmt.Errorf("pas de réponse en %s : %w", r.timeout, ErrStuck)
	}
}

// Resolve rend p (absolu dans la machine) sans plus aucun lien symbolique, relatif à la racine
// (« etc/mysql/mariadb.cnf »). Un lien absolu repart de la racine de la machine, « .. » ne
// remonte pas au-dessus. Un élément absent rend fs.ErrNotExist.
func (r *Root) Resolve(p string) (string, error) {
	return call(r, func() (string, error) { return r.resolve(p) })
}

func (r *Root) resolve(p string) (string, error) {
	todo := splitPath(p)
	var done []string
	for hops := 0; len(todo) > 0; {
		cur := path.Join(append(done, todo[0])...)
		fi, err := r.rt.Lstat(cur)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			done, todo = append(done, todo[0]), todo[1:]
			continue
		}
		hops++
		if hops > maxLinks {
			return "", fmt.Errorf("%s : plus de %d liens symboliques : %w (%w)", p, maxLinks, ErrLoop, fs.ErrNotExist)
		}
		target, err := r.rt.Readlink(cur)
		if err != nil {
			return "", err
		}
		if !path.IsAbs(target) {
			target = path.Join("/", path.Join(done...), target)
		}
		todo, done = append(splitPath(target), todo[1:]...), nil
	}
	if len(done) == 0 {
		return ".", nil
	}
	return path.Join(done...), nil
}

// splitPath : les éléments d'un chemin, rapporté à la racine (« /a/../b » → [b]).
func splitPath(p string) []string {
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// Open ouvre un fichier normal, sans bloquer. Un dossier rend fs.ErrInvalid, tout autre type
// ErrNotRegular, sans l'avoir ouvert quand c'est visible avant.
func (r *Root) Open(p string) (*File, error) {
	f, err := call(r, func() (*os.File, error) { return r.open(p) })
	if err != nil {
		return nil, err
	}
	return &File{f: f, r: r}, nil
}

func (r *Root) open(p string) (*os.File, error) {
	rel, err := r.resolve(p)
	if err != nil {
		return nil, err
	}
	if fi, err := r.rt.Lstat(rel); err != nil {
		return nil, err
	} else if err := regular(p, fi); err != nil {
		return nil, err
	}
	f, err := r.rt.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat() // le fichier a pu changer entre-temps : c'est l'ouvert qui compte
	if err == nil {
		err = regular(p, fi)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// File est un fichier normal ouvert sous une racine ; chaque lecture a le délai de la racine.
type File struct {
	f   *os.File
	r   *Root
	buf []byte // lu par le fil d'exécution de call : jamais le tampon de l'appelant
}

// Read lit un bloc, dans le délai.
func (f *File) Read(b []byte) (int, error) {
	if cap(f.buf) < len(b) {
		f.buf = make([]byte, len(b))
	}
	buf := f.buf[:len(b)]
	n, err := call(f.r, func() (int, error) { return f.f.Read(buf) })
	copy(b, buf[:n])
	return n, err
}

// Stat décrit le fichier ouvert.
func (f *File) Stat() (fs.FileInfo, error) {
	return call(f.r, func() (fs.FileInfo, error) { return f.f.Stat() })
}

// Close ferme le fichier ; sur une racine bloquée, la fermeture est laissée en arrière-plan.
func (f *File) Close() error {
	if f.r.stuck.Load() {
		go func() { _ = f.f.Close() }()
		return nil
	}
	_, err := call(f.r, func() (struct{}, error) { return struct{}{}, f.f.Close() })
	return err
}

func regular(p string, fi fs.FileInfo) error {
	switch {
	case fi.IsDir():
		return fmt.Errorf("%s est un dossier : %w", p, fs.ErrInvalid)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s : %w", p, ErrNotRegular)
	}
	return nil
}

// ReadFile lit un fichier normal d'au plus limit octets (au-delà : ErrTooLarge).
func (r *Root) ReadFile(p string, limit int64) ([]byte, error) {
	f, err := r.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // lecture seule
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s : plus de %d octets : %w", p, limit, ErrTooLarge)
	}
	return b, nil
}

// ReadDir liste un dossier, trié.
func (r *Root) ReadDir(p string) ([]fs.DirEntry, error) {
	return call(r, func() ([]fs.DirEntry, error) {
		rel, err := r.resolve(p)
		if err != nil {
			return nil, err
		}
		return fs.ReadDir(r.rt.FS(), rel)
	})
}

// Stat décrit un fichier, liens suivis sous la racine.
func (r *Root) Stat(p string) (fs.FileInfo, error) {
	return call(r, func() (fs.FileInfo, error) {
		rel, err := r.resolve(p)
		if err != nil {
			return nil, err
		}
		return r.rt.Lstat(rel)
	})
}

// Readlink rend la cible du lien p lui-même (ses dossiers parents résolus sous la racine).
func (r *Root) Readlink(p string) (string, error) {
	return call(r, func() (string, error) {
		dir, err := r.resolve(path.Dir(path.Clean("/" + p)))
		if err != nil {
			return "", err
		}
		return r.rt.Readlink(path.Join(dir, path.Base(p)))
	})
}

// FS : la racine comme fs.FS, pour parcourir des dossiers déjà résolus (Resolve) avec
// fs.ReadDir et fs.WalkDir, dans le délai. Les fichiers, eux, s'ouvrent par Open : fs.FS
// ouvrirait une FIFO en bloquant ; Open de FS refuse donc tout sauf un dossier.
func (r *Root) FS() fs.FS { return dirFS{r} }

type dirFS struct{ r *Root }

func (dirFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
}

func (d dirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return call(d.r, func() ([]fs.DirEntry, error) { return fs.ReadDir(d.r.rt.FS(), name) })
}

func (d dirFS) Stat(name string) (fs.FileInfo, error) {
	return call(d.r, func() (fs.FileInfo, error) { return d.r.rt.Lstat(name) })
}
