package intrusion

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
)

// maxJournalFiles : fichiers de journal lus au plus, les plus récents (le fichier actif et les
// derniers archivés suffisent aux connexions des derniers jours).
const maxJournalFiles = 4

// OpenJournalFiles ouvre les fichiers du journal système (system.journal et ses archives)
// rangés sous root/var/log/journal/<machine-id>, root étant le système de fichiers d'une autre
// machine vu de l'hôte (conteneur Incus). Ce système de fichiers appartient à cette machine :
// chaque élément du chemin est ouvert sans suivre aucun lien, pour qu'un lien posé dans la
// machine (var/log/journal → /var/log/journal) ne fasse pas lire le journal de l'hôte.
// Sans dossier de journal : ErrNotExist.
func OpenJournalFiles(root string) ([]*os.File, error) {
	fd, err := openDirBeneath(root, "var", "log", "journal")
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), "journal")
	defer func() { _ = dir.Close() }()
	ids, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var all []journalFile
	for _, id := range ids {
		all = append(all, systemJournals(fd, id)...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].mod > all[j].mod })
	var out []*os.File
	for i, c := range all {
		if i < maxJournalFiles {
			out = append(out, c.f)
		} else {
			_ = c.f.Close()
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("aucun fichier de journal système dans var/log/journal : %w", ErrNotExist)
	}
	return out, nil
}

type journalFile struct {
	f   *os.File
	mod int64
}

// openDirBeneath ouvre root puis chaque dossier de parts, un à un, sans suivre de lien.
func openDirBeneath(root string, parts ...string) (int, error) {
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("%s : %w", root, mapErr(err))
	}
	for _, c := range parts {
		next, err := syscall.Openat(fd, c, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = syscall.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("%s de la machine : %w", strings.Join(parts, "/"), nofollowErr(err))
		}
		fd = next
	}
	return fd, nil
}

// systemJournals ouvre les fichiers du journal système du dossier id (un identifiant de
// machine), sans suivre de lien ; les autres entrées sont ignorées.
func systemJournals(parent int, id string) []journalFile {
	sub, err := syscall.Openat(parent, id, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil // fichier, lien ou dossier illisible
	}
	d := os.NewFile(uintptr(sub), id)
	defer func() { _ = d.Close() }()
	names, _ := d.Readdirnames(-1)
	var out []journalFile
	for _, n := range names {
		if n != "system.journal" && (!strings.HasPrefix(n, "system@") || !strings.HasSuffix(n, ".journal")) {
			continue
		}
		ffd, err := syscall.Openat(sub, n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		f := os.NewFile(uintptr(ffd), n)
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			_ = f.Close()
			continue
		}
		out = append(out, journalFile{f, st.ModTime().UnixNano()})
	}
	return out
}

// nofollowErr : un lien à la place d'un dossier (ELOOP, ou ENOTDIR avec O_DIRECTORY) est refusé.
func nofollowErr(err error) error {
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
		return errors.New("un lien ou un fichier remplace un dossier : refusé")
	}
	return mapErr(err)
}
