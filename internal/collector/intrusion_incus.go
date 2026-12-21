package collector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/incus"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/services"
)

// IncusFiles est la part de l'API Incus dont les contrôles d'intrusion ont besoin.
type IncusFiles interface {
	StatFile(ctx context.Context, in incus.Instance, path string) (incus.FileStat, error)
	ListDir(ctx context.Context, in incus.Instance, path string) ([]string, error)
	ReadFileMax(ctx context.Context, in incus.Instance, path string, limit int64) ([]byte, error)
	CopyFileMax(ctx context.Context, in incus.Instance, path string, w io.Writer, limit int64) (int64, error)
}

// IncusExec lance une commande dans une instance et rend sa sortie (incus.Client.ExecOutput).
type IncusExec interface {
	ExecOutput(ctx context.Context, in incus.Instance, cmd []string, limit int64) ([]byte, error)
}

// IncusReader lit les fichiers d'une instance Incus pour les contrôles d'intrusion.
type IncusReader struct {
	API IncusFiles
	In  incus.Instance
	// Storage : dossier des pools de stockage d'Incus vu du collecteur (défaut
	// incus.StoragePools), d'où se lit le journal d'un conteneur.
	Storage string
	// Spool : dossier de l'hôte où le journal d'une machine virtuelle est copié le temps de le
	// lire (défaut : le dossier temporaire). Sur disque : /tmp est souvent en mémoire.
	Spool string
	// Proc : le /proc, vu de l'hôte, de l'init d'un conteneur (IncusSource.initProc ; "" :
	// inconnu). L'API des fichiers ne lit pas /proc : ses ports se lisent là.
	Proc string
	// Root : la racine du conteneur vue de l'hôte (<Proc>/root), lue par rootfs (nil : par l'API
	// des fichiers, pour une machine virtuelle ou un init inconnu). Liens confinés au conteneur,
	// fichiers normaux seulement, taille bornée et délai par opération ; une chaîne de liens de
	// plus de 8 maillons n'y aveugle plus un contrôle entier.
	Root *intrusion.RootReader
}

// PortProcesses : pour un conteneur dont l'init se lit depuis l'hôte, les processus qui tiennent
// ses sockets en écoute (même lecture que son écoute à l'inventaire). Une machine virtuelle n'en
// dit rien : ses ports gardent la commande ss qui les montre.
func (r IncusReader) PortProcesses(context.Context) (map[string][]services.PortProcess, bool) {
	if r.Proc == "" {
		return nil, false
	}
	return services.ReadPortProcessesOf(filepath.Dir(r.Proc), filepath.Base(r.Proc), filepath.Join(r.Proc, "root"))
}

// ExePackages : le paquet dpkg des exécutables du conteneur.
func (r IncusReader) ExePackages(_ context.Context, exes map[string]bool) (map[string]string, bool) {
	if r.Proc == "" {
		return nil, false
	}
	pkgs, err := services.DpkgOwners(filepath.Join(r.Proc, "root"), exes)
	return pkgs, err == nil
}

// Close ferme la racine du conteneur, ouverte le temps du passage.
func (r IncusReader) Close() error {
	if r.Root == nil {
		return nil
	}
	return r.Root.Close()
}

// Journal lit le journal de systemd d'une instance, par le journalctl de l'hôte ; rien n'est
// exécuté dans l'instance. Un conteneur est lu depuis l'hôte : ses fichiers, sous son système
// de fichiers, sont ouverts sans suivre de lien. Une machine virtuelle est lue par l'API de
// fichiers de son agent (vmJournal), dans un budget d'octets. Un stockage qu'on ne voit pas
// d'ici (LVM, Ceph, collecteur en conteneur) donne ErrUnsupported avec la raison.
func (r IncusReader) Journal(ctx context.Context, q intrusion.JournalQuery, limit int64) ([]byte, error) {
	if r.In.Type != incus.TypeContainer {
		return r.vmJournal(ctx, q, limit)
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
	return journalFiles(ctx, files, q, limit)
}

// journalFiles lance le journalctl de l'hôte sur des fichiers ouverts (remplacé dans les tests).
var journalFiles = intrusion.JournalFiles

// vmJournalBudget : octets lus au plus par l'agent d'une machine virtuelle, à chaque passage,
// dans les fichiers de son journal, copiés sur le disque de l'hôte sans passer par la mémoire.
// L'API de fichiers ne lit un fichier qu'en entier : le fichier actif doit tenir dans ce
// budget, les archives les plus récentes s'y ajoutent. journald borne un fichier à 128 Mo par
// défaut (SystemMaxFileSize) : le fichier actif tient toujours, sauf réglage contraire.
const vmJournalBudget = 128 << 20

// vmJournalDirs : où journald écrit dans la machine, de façon persistante ou non.
var vmJournalDirs = []string{"/var/log/journal", "/run/log/journal"}

type vmJournalFile struct {
	path string
	size int64
	mod  time.Time
}

// vmJournal lit le journal d'une machine virtuelle par son agent : les fichiers du journal
// système, du plus récent au plus ancien, tant qu'ils tiennent dans vmJournalBudget (au plus
// quatre), copiés dans un dossier temporaire privé de l'hôte (effacé ensuite) puis lus par
// le journalctl de l'hôte. Un fichier actif trop gros rend la lecture impossible, avec le
// réglage qui la rend possible.
func (r IncusReader) vmJournal(ctx context.Context, q intrusion.JournalQuery, limit int64) ([]byte, error) {
	found, err := r.vmJournalFiles(ctx)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("aucun fichier de journal système dans la machine virtuelle : %w", intrusion.ErrUnsupported)
	}
	if found[0].size > vmJournalBudget {
		// Le motif tient dans une ligne de la page (240 caractères avec ce qui le précède) :
		// le remède d'abord, le chemin se lit dans la VM.
		return nil, fmt.Errorf("journal de la VM trop gros pour son agent (%d Mo, au plus %d Mo) : réglez-y SystemMaxFileSize=%dM (journald.conf) : %w",
			found[0].size>>20, vmJournalBudget>>20, vmJournalBudget>>20, intrusion.ErrUnsupported)
	}
	// journalctl refuse un fichier déjà effacé : les copies vivent dans un dossier privé,
	// effacé avec elles une fois le journal lu.
	sweepSpool(r.Spool, time.Now())
	tmp, err := os.MkdirTemp(r.Spool, spoolPrefix)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	files, err := r.copyJournals(ctx, tmp, found)
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	if err != nil {
		return nil, err
	}
	return journalFiles(ctx, files, q, limit)
}

// spoolPrefix : nom des dossiers de copie du journal d'une VM.
const spoolPrefix = "argonis-journal-"

// spoolStale : âge au-delà duquel un dossier de copie est un reste (collecteur tué pendant une
// lecture, defer jamais exécuté). Une copie et sa lecture prennent quelques secondes.
const spoolStale = time.Hour

// sweepSpool efface les dossiers de copie laissés dans spool par un collecteur interrompu :
// sans cela, jusqu'à 128 Mo resteraient pour toujours à côté de la base.
func sweepSpool(spool string, now time.Time) {
	dir := cmp.Or(spool, os.TempDir())
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), spoolPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > spoolStale {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
}

// copyJournals copie dans dir les plus récents des fichiers found, au plus maxVMJournalFiles et
// vmJournalBudget octets. Les fichiers rendus sont ouverts, même avec une erreur.
func (r IncusReader) copyJournals(ctx context.Context, dir string, found []vmJournalFile) ([]*os.File, error) {
	var files []*os.File
	var used int64
	for _, jf := range found {
		if len(files) == maxVMJournalFiles || used+jf.size > vmJournalBudget {
			break
		}
		f, n, err := r.copyJournal(ctx, dir, jf.path, vmJournalBudget-used)
		switch {
		case err == nil:
			files, used = append(files, f), used+n
		case len(files) > 0 && errors.Is(err, incus.ErrTooLarge):
			return files, nil // une archive a grossi entre-temps : on s'en passe
		default:
			return files, fmt.Errorf("journal de la machine virtuelle (%s) : %w", jf.path, err)
		}
	}
	return files, nil
}

// maxVMJournalFiles : fichiers du journal d'une VM lus au plus (le fichier actif et les
// dernières archives suffisent aux connexions des derniers jours).
const maxVMJournalFiles = 4

// vmJournalFiles rend les fichiers du journal système de la machine, les plus récents d'abord.
func (r IncusReader) vmJournalFiles(ctx context.Context) ([]vmJournalFile, error) {
	var out []vmJournalFile
	for _, dir := range vmJournalDirs {
		ids, err := r.API.ListDir(ctx, r.In, dir)
		if errors.Is(err, incus.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s de la machine virtuelle : %w", dir, err)
		}
		for _, id := range ids {
			out = append(out, r.systemJournals(ctx, dir+"/"+id)...)
		}
		if len(out) > 0 {
			break // le journal persistant, sinon celui de /run
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].mod.After(out[j].mod) })
	return out, nil
}

// systemJournals rend les fichiers du journal système (system.journal et ses archives) du
// dossier d'un identifiant de machine ; les autres entrées, liens compris, sont ignorées.
func (r IncusReader) systemJournals(ctx context.Context, dir string) []vmJournalFile {
	names, err := r.API.ListDir(ctx, r.In, dir)
	if err != nil {
		return nil // un fichier, ou un dossier illisible
	}
	var out []vmJournalFile
	for _, n := range names {
		if n != "system.journal" && (!strings.HasPrefix(n, "system@") || !strings.HasSuffix(n, ".journal")) {
			continue
		}
		st, err := r.API.StatFile(ctx, r.In, dir+"/"+n)
		if err == nil && st.Type == "file" {
			out = append(out, vmJournalFile{dir + "/" + n, st.Size, st.ModTime})
		}
	}
	return out
}

// copyJournal lit un fichier du journal de la VM (au plus limit octets) dans un fichier du
// dossier privé dir, pour journalctl.
func (r IncusReader) copyJournal(ctx context.Context, dir, path string, limit int64) (*os.File, int64, error) {
	f, err := os.CreateTemp(dir, "*.journal")
	if err != nil {
		return nil, 0, err
	}
	n, err := r.API.CopyFileMax(ctx, r.In, path, f, limit)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	return f, n, nil
}

func incusErr(err error) error {
	switch {
	case errors.Is(err, incus.ErrNotFound):
		return intrusion.ErrNotExist
	case errors.Is(err, incus.ErrTooLarge):
		return intrusion.ErrTooLarge
	case errors.Is(err, incus.ErrNotRegular):
		return intrusion.ErrNotRegular
	case errors.Is(err, incus.ErrLinkLoop):
		return fmt.Errorf("%w (%w)", intrusion.ErrLinkLoop, err)
	}
	return err
}

// Stat décrit un fichier de l'instance.
func (r IncusReader) Stat(ctx context.Context, path string) (intrusion.FileInfo, error) {
	if r.Root != nil {
		return r.Root.Stat(ctx, path)
	}
	st, err := r.API.StatFile(ctx, r.In, path)
	if err != nil {
		return intrusion.FileInfo{}, incusErr(err)
	}
	return intrusion.FileInfo{Size: st.Size, ModTime: st.ModTime, IsDir: st.Type == "directory"}, nil
}

// Read lit un fichier de l'instance, d'au plus limit octets. /proc ne se lit pas par l'API des
// fichiers : un conteneur répond « absent », l'agent d'une machine virtuelle annonce une taille
// nulle et rend un fichier vide. Pour un conteneur, celui de son init est lu depuis l'hôte (même
// espace réseau) ; pour une machine virtuelle, cat le lit dans l'invité (exec, par son agent) ;
// à défaut le contrôle est « indisponible ici », jamais « impossible ».
func (r IncusReader) Read(ctx context.Context, path string, limit int64) ([]byte, error) {
	if rest, ok := strings.CutPrefix(path, "/proc/"); ok {
		return r.readProc(ctx, rest, limit)
	}
	if r.Root != nil {
		return r.Root.Read(ctx, path, limit)
	}
	b, err := r.API.ReadFileMax(ctx, r.In, path, limit)
	return b, incusErr(err)
}

func (r IncusReader) readProc(ctx context.Context, rest string, limit int64) ([]byte, error) {
	if r.Proc != "" {
		return intrusion.LocalReader{Root: r.Proc}.Read(ctx, rest, limit)
	}
	if r.In.Type == incus.TypeContainer {
		return nil, fmt.Errorf("processus init du conteneur introuvable depuis l'hôte : %w", intrusion.ErrUnavailable)
	}
	b, err := r.API.ReadFileMax(ctx, r.In, "/proc/"+rest, limit)
	if err == nil && len(b) > 0 {
		return b, nil
	}
	ex, ok := r.API.(IncusExec)
	if !ok {
		return nil, fmt.Errorf("/proc de la machine virtuelle illisible par l'agent Incus : %w", intrusion.ErrUnavailable)
	}
	// Une commande sans shell, au chemin fixé par le contrôle (« net/tcp ») : rien d'interprété.
	b, err = ex.ExecOutput(ctx, r.In, []string{"cat", "/proc/" + rest}, limit)
	switch {
	case errors.Is(err, incus.ErrNotFound), errors.Is(err, incus.ErrTooLarge):
		return nil, incusErr(err)
	case err != nil:
		return nil, fmt.Errorf("/proc de la machine virtuelle illisible par l'agent Incus (%w) : %w", err, intrusion.ErrUnavailable)
	}
	return b, nil
}

// Tail : l'API des fichiers d'Incus ne sait pas lire une fin de fichier.
func (IncusReader) Tail(context.Context, string, int64) ([]byte, error) {
	return nil, intrusion.ErrUnsupported
}

// List renvoie les noms d'un dossier de l'instance.
func (r IncusReader) List(ctx context.Context, dir string) ([]string, error) {
	if r.Root != nil {
		return r.Root.List(ctx, dir)
	}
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
