package intrusion

import (
	"context"
	"sort"
	"strings"
	"time"
)

// MemReader est un Reader en mémoire, utilisé par les tests (de ce paquet et du collecteur).
type MemReader struct {
	Files       map[string]string
	Mods        map[string]time.Time
	SupportTail bool

	Reads     []string
	Lists     []string
	StatCalls int
}

// NewMemReader sert les fichiers donnés (chemin → contenu).
func NewMemReader(files map[string]string) *MemReader {
	return &MemReader{Files: files, Mods: map[string]time.Time{}}
}

// SetMod fixe la date de modification d'un fichier.
func (m *MemReader) SetMod(path string, t time.Time) { m.Mods[path] = t }

func (m *MemReader) isDir(p string) bool {
	pre := strings.TrimRight(p, "/") + "/"
	for f := range m.Files {
		if strings.HasPrefix(f, pre) {
			return true
		}
	}
	return false
}

// Stat décrit un fichier ; un dossier existe dès qu'un fichier y est.
func (m *MemReader) Stat(_ context.Context, path string) (FileInfo, error) {
	m.StatCalls++
	if c, ok := m.Files[path]; ok {
		return FileInfo{Size: int64(len(c)), ModTime: m.Mods[path]}, nil
	}
	if m.isDir(path) {
		return FileInfo{Size: -1, IsDir: true}, nil
	}
	return FileInfo{}, ErrNotExist
}

func (m *MemReader) Read(_ context.Context, path string, limit int64) ([]byte, error) {
	c, ok := m.Files[path]
	if !ok {
		return nil, ErrNotExist
	}
	m.Reads = append(m.Reads, path)
	if int64(len(c)) > limit {
		return nil, ErrTooLarge
	}
	return []byte(c), nil
}

// Tail lit la fin d'un fichier si SupportTail.
func (m *MemReader) Tail(_ context.Context, path string, limit int64) ([]byte, error) {
	if !m.SupportTail {
		return nil, ErrUnsupported
	}
	c, ok := m.Files[path]
	if !ok {
		return nil, ErrNotExist
	}
	m.Reads = append(m.Reads, path)
	if int64(len(c)) > limit {
		c = c[int64(len(c))-limit:]
	}
	return []byte(c), nil
}

// List renvoie les noms d'un dossier, triés.
func (m *MemReader) List(_ context.Context, dir string) ([]string, error) {
	m.Lists = append(m.Lists, dir)
	pre := strings.TrimRight(dir, "/") + "/"
	set := map[string]bool{}
	for f := range m.Files {
		if rest, ok := strings.CutPrefix(f, pre); ok {
			set[strings.SplitN(rest, "/", 2)[0]] = true
		}
	}
	if len(set) == 0 {
		return nil, ErrNotExist
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}
