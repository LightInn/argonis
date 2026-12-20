package intrusion

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Journal lit le journal de systemd de la machine avec journalctl : les entries entrées les
// plus récentes de ces unités, les plus récentes d'abord, seulement le champ MESSAGE (plus
// ceux que journalctl ajoute toujours : curseur, dates). La lecture s'arrête à limit octets ;
// la dernière ligne, alors coupée, est à ignorer. Sans journalctl : ErrUnsupported.
//
// Le processus hérite de la priorité minimale du fil du contrôle (voir LowPriority).
func (l LocalReader) Journal(ctx context.Context, units []string, entries int, limit int64) ([]byte, error) {
	var extra []string
	if root := strings.TrimRight(l.Root, "/"); root != "" {
		extra = append(extra, "--root="+root)
	}
	return journalctl(ctx, extra, nil, units, entries, limit)
}

// JournalFiles lit, avec le journalctl de l'hôte, des fichiers de journal déjà ouverts (voir
// OpenJournalFiles) : ils sont transmis au processus et rouverts par /proc/self/fd, jamais par
// leur chemin, qu'une machine lue de l'extérieur pourrait détourner entre-temps.
func JournalFiles(ctx context.Context, files []*os.File, units []string, entries int, limit int64) ([]byte, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("aucun fichier de journal : %w", ErrUnsupported)
	}
	extra := make([]string, len(files))
	for i := range files {
		extra[i] = "--file=/proc/self/fd/" + strconv.Itoa(3+i)
	}
	return journalctl(ctx, extra, files, units, entries, limit)
}

func journalctl(ctx context.Context, extra []string, files []*os.File, units []string, entries int, limit int64) ([]byte, error) {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, fmt.Errorf("journalctl introuvable sur l'hôte : %w", ErrUnsupported)
	}
	args := []string{"--no-pager", "--quiet", "--reverse", "--output=json", "--output-fields=MESSAGE", "--lines=" + strconv.Itoa(entries)}
	args = append(args, extra...)
	for _, u := range units {
		args = append(args, "--unit="+u)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // binaire système, arguments fixes
	cmd.ExtraFiles = files
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	b, rerr := io.ReadAll(io.LimitReader(out, limit))
	truncated := int64(len(b)) >= limit
	if truncated {
		cancel() // assez lu : journalctl est arrêté
	}
	werr := cmd.Wait()
	switch {
	case rerr != nil:
		return nil, rerr
	case truncated:
		return b, nil
	case werr != nil:
		var ee *exec.ExitError
		if msg := strings.TrimSpace(stderr.String()); errors.As(werr, &ee) && msg != "" {
			return nil, fmt.Errorf("journalctl : %s", trunc(msg, 200))
		}
		return nil, fmt.Errorf("journalctl : %w", werr)
	}
	return b, nil
}
