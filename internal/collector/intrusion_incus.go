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
	ReadFileMax(ctx context.Context, in incus.Instance, path string, limit int64) ([]byte, error)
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

// Stat décrit un fichier de l'instance.
func (r IncusReader) Stat(ctx context.Context, path string) (intrusion.FileInfo, error) {
	st, err := r.API.StatFile(ctx, r.In, path)
	if err != nil {
		return intrusion.FileInfo{}, incusErr(err)
	}
	return intrusion.FileInfo{Size: st.Size, ModTime: st.ModTime, IsDir: st.Type == "directory"}, nil
}

// Read lit un fichier de l'instance, d'au plus limit octets.
func (r IncusReader) Read(ctx context.Context, path string, limit int64) ([]byte, error) {
	b, err := r.API.ReadFileMax(ctx, r.In, path, limit)
	return b, incusErr(err)
}

// Tail : l'API des fichiers d'Incus ne sait pas lire une fin de fichier.
func (IncusReader) Tail(context.Context, string, int64) ([]byte, error) {
	return nil, intrusion.ErrUnsupported
}

// List renvoie les noms d'un dossier de l'instance.
func (r IncusReader) List(ctx context.Context, dir string) ([]string, error) {
	l, err := r.API.ListDir(ctx, r.In, dir)
	return l, incusErr(err)
}

// stoppedReader : l'instance est arrêtée, aucun fichier n'est lisible. Chaque contrôle échoue,
// le passage est enregistré « impossible » avec ce motif.
type stoppedReader struct{}

var errStopped = errors.New("machine arrêtée")

func (stoppedReader) Stat(context.Context, string) (intrusion.FileInfo, error) {
	return intrusion.FileInfo{}, errStopped
}
func (stoppedReader) Read(context.Context, string, int64) ([]byte, error) { return nil, errStopped }
func (stoppedReader) Tail(context.Context, string, int64) ([]byte, error) { return nil, errStopped }
func (stoppedReader) List(context.Context, string) ([]string, error)      { return nil, errStopped }
