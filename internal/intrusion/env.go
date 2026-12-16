package intrusion

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

const (
	MaxFile = 1 << 20   // taille maximale lue pour un fichier
	MaxTail = 256 << 10 // fin de journal lue
)

// FileStamp est ce que l'on retient d'un fichier suivi pour ne pas le relire s'il n'a pas bougé.
type FileStamp struct {
	Fingerprint string
	Size        int64
	ModTime     time.Time
}

// FileCache : clé = chemin.
type FileCache map[string]FileStamp

// Env est ce qu'un contrôle a le droit d'utiliser : lectures bornées, limitées en débit, comptées.
type Env struct {
	r             Reader
	cache         FileCache
	th            *Throttle
	files, nbytes int64
}

func NewEnv(r Reader, cache FileCache, t *Throttle) *Env {
	return &Env{r: r, cache: cache, th: t}
}

// Clock est l'horloge du limiteur.
func (e *Env) Clock() Clock { return e.th.Clock() }

// Counters : fichiers ouverts et octets lus depuis la création de l'Env.
func (e *Env) Counters() (files, bytes int64) { return e.files, e.nbytes }

func (e *Env) Stat(ctx context.Context, path string) (FileInfo, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return FileInfo{}, err
	}
	return e.r.Stat(ctx, path)
}

func (e *Env) Read(ctx context.Context, path string) ([]byte, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	e.files++
	b, err := e.r.Read(ctx, path, MaxFile)
	if errors.Is(err, ErrTooLarge) {
		e.nbytes += MaxFile + 1 // le lecteur a lu au plus max+1 octets
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	e.nbytes += int64(len(b))
	if err := e.th.WaitBytes(ctx, len(b)); err != nil {
		return nil, err
	}
	return b, nil
}

// Tail lit la fin d'un journal ; à défaut, le fichier entier s'il tient dans MaxFile.
func (e *Env) Tail(ctx context.Context, path string) ([]byte, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	e.files++
	b, err := e.r.Tail(ctx, path, MaxTail)
	if errors.Is(err, ErrUnsupported) {
		e.files--
		return e.Read(ctx, path)
	}
	if err != nil {
		return nil, err
	}
	e.nbytes += int64(len(b))
	return b, e.th.WaitBytes(ctx, len(b))
}

func (e *Env) List(ctx context.Context, dir string) ([]string, error) {
	if err := e.th.WaitFile(ctx); err != nil {
		return nil, err
	}
	return e.r.List(ctx, dir)
}

// Fingerprint rend « sha256:<hex> » du contenu. Si le cache a la même taille et la même date
// (toutes deux connues), le fichier n'est pas relu.
func (e *Env) Fingerprint(ctx context.Context, path string) (string, FileInfo, error) {
	info, err := e.Stat(ctx, path)
	if err != nil {
		return "", FileInfo{}, err
	}
	if info.IsDir {
		return "", info, ErrIsDir
	}
	if c, ok := e.cache[path]; ok && info.Size >= 0 && !info.ModTime.IsZero() &&
		c.Size == info.Size && c.ModTime.Equal(info.ModTime) && c.Fingerprint != "" {
		return c.Fingerprint, info, nil
	}
	b, err := e.Read(ctx, path)
	if err != nil {
		return "", info, err
	}
	sum := sha256.Sum256(b)
	info.Size = int64(len(b))
	return "sha256:" + hex.EncodeToString(sum[:]), info, nil
}
