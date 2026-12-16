package collector

import (
	"context"
	"errors"

	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/intrusion"
)

// IncusFiles est la part de l'API Incus dont les contrôles d'intrusion ont besoin.
type IncusFiles interface {
	StatFile(ctx context.Context, in incus.Instance, path string) (incus.FileStat, error)
	ListDir(ctx context.Context, in incus.Instance, path string) ([]string, error)
	ReadFileMax(ctx context.Context, in incus.Instance, path string, max int64) ([]byte, error)
}

// IncusReader lit les fichiers d'une instance Incus pour les contrôles d'intrusion.
type IncusReader struct {
	API IncusFiles
	In  incus.Instance
}

func incusErr(err error) error {
	switch {
	case errors.Is(err, incus.ErrNotFound):
		return intrusion.ErrNotExist
	case errors.Is(err, incus.ErrTooLarge):
		return intrusion.ErrTooLarge
	}
	return err
}

func (r IncusReader) Stat(ctx context.Context, path string) (intrusion.FileInfo, error) {
	st, err := r.API.StatFile(ctx, r.In, path)
	if err != nil {
		return intrusion.FileInfo{}, incusErr(err)
	}
	return intrusion.FileInfo{Size: st.Size, ModTime: st.ModTime, IsDir: st.Type == "directory"}, nil
}

func (r IncusReader) Read(ctx context.Context, path string, max int64) ([]byte, error) {
	b, err := r.API.ReadFileMax(ctx, r.In, path, max)
	return b, incusErr(err)
}

// Tail : l'API des fichiers d'Incus ne sait pas lire une fin de fichier.
func (r IncusReader) Tail(context.Context, string, int64) ([]byte, error) {
	return nil, intrusion.ErrUnsupported
}

func (r IncusReader) List(ctx context.Context, dir string) ([]string, error) {
	l, err := r.API.ListDir(ctx, r.In, dir)
	return l, incusErr(err)
}
