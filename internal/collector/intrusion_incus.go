package collector

import (
	"cmp"
	"context"
	"errors"
	"fmt"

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
	// Storage : dossier des pools de stockage d'Incus vu du collecteur (défaut
	// incus.StoragePools), d'où se lit le journal d'un conteneur.
	Storage string
}

// Journal lit le journal de systemd d'un conteneur depuis l'hôte : ses fichiers, sous le
// système de fichiers du conteneur, sont ouverts sans suivre de lien puis lus par le
// journalctl de l'hôte. Rien n'est exécuté dans l'instance. Une machine virtuelle, ou un
// stockage qu'on ne voit pas d'ici (LVM, Ceph, collecteur en conteneur), donne ErrUnsupported
// avec la raison.
func (r IncusReader) Journal(ctx context.Context, units []string, entries int, limit int64) ([]byte, error) {
	if r.In.Type != "container" {
		return nil, fmt.Errorf("machine virtuelle : son journal ne se lit que de l'intérieur : %w", intrusion.ErrUnsupported)
	}
	root, ok := r.In.Rootfs(cmp.Or(r.Storage, incus.StoragePools))
	if !ok {
		return nil, fmt.Errorf("disque de l'instance inconnu : %w", intrusion.ErrUnsupported)
	}
	files, err := intrusion.OpenJournalFiles(root)
	if err != nil {
		return nil, fmt.Errorf("journal du conteneur hors d'atteinte depuis l'hôte (%w) : %w", err, intrusion.ErrUnsupported)
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	return intrusion.JournalFiles(ctx, files, units, entries, limit)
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
