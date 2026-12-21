package intrusion

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Journal lit le journal de systemd de la machine avec journalctl : les entries entrées les
// plus récentes de ces unités, les plus récentes d'abord, seulement le champ MESSAGE (plus
// ceux que journalctl ajoute toujours : curseur, dates). La lecture s'arrête à limit octets ;
// la dernière ligne, alors coupée, est à ignorer. Sans journalctl : ErrUnsupported.
//
// Le processus hérite de la priorité minimale du fil du contrôle (voir LowPriority).
//
// Si journalctl ne lit pas le journal de la machine (identifiant de machine changé depuis
// l'installation, journal d'une autre racine…), ses fichiers sont lus un à un, ouverts sans
// suivre de lien (voir OpenJournalFiles) ; l'erreur rendue est alors celle de la première
// lecture, avec celle du repli.
func (l LocalReader) Journal(ctx context.Context, q JournalQuery, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, journalTimeout)
	defer cancel()
	var extra []string
	root := strings.TrimRight(l.Root, "/")
	if root != "" {
		extra = append(extra, "--root="+root)
	}
	b, err := journalctl(ctx, extra, nil, q, limit)
	if err == nil || errors.Is(err, ErrUnsupported) || ctx.Err() != nil {
		return b, err
	}
	files, ferr := OpenJournalFiles(cmp.Or(root, "/"))
	if ferr != nil {
		return nil, err
	}
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	b, ferr = JournalFiles(ctx, files, q, limit)
	if ferr != nil {
		return nil, fmt.Errorf("%w ; fichiers du journal : %w", err, ferr)
	}
	return b, nil
}

// journalTimeout borne une lecture du journal : un journal énorme ou un disque lent ne doit
// pas manger le budget du passage.
const journalTimeout = time.Minute

// JournalFiles lit, avec le journalctl de l'hôte, des fichiers de journal déjà ouverts (voir
// OpenJournalFiles) : ils sont transmis au processus et rouverts par /proc/self/fd, jamais par
// leur chemin, qu'une machine lue de l'extérieur pourrait détourner entre-temps.
func JournalFiles(ctx context.Context, files []*os.File, q JournalQuery, limit int64) ([]byte, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("aucun fichier de journal : %w", ErrUnsupported)
	}
	extra := make([]string, len(files))
	for i := range files {
		extra[i] = "--file=/proc/self/fd/" + strconv.Itoa(3+i)
	}
	return journalctl(ctx, extra, files, q, limit)
}

func journalctl(ctx context.Context, extra []string, files []*os.File, q JournalQuery, limit int64) ([]byte, error) {
	b, err := runJournalctl(ctx, extra, files, q, limit)
	if err != nil && q.Grep != "" && ctx.Err() == nil {
		// Un journalctl sans filtre de motif (compilé sans PCRE2, ou antérieur à systemd 237)
		// refuse --grep : on relit sans, le contrôle trie lui-même les messages.
		q.Grep, q.Skip = "", nil
		return runJournalctl(ctx, extra, files, q, limit)
	}
	return b, err
}

func runJournalctl(ctx context.Context, extra []string, files []*os.File, q JournalQuery, limit int64) ([]byte, error) {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, fmt.Errorf("journalctl introuvable sur l'hôte : %w", ErrUnsupported)
	}
	args := []string{"--no-pager", "--quiet", "--reverse", "--output=json", "--output-fields=MESSAGE", "--lines=" + strconv.Itoa(q.Entries)}
	args = append(args, extra...)
	for _, u := range q.Units {
		args = append(args, "--unit="+u)
	}
	if q.Grep != "" {
		args = append(args, "--grep="+q.Pattern(), "--case-sensitive=true")
	}
	if !q.Since.IsZero() {
		args = append(args, "--since=@"+strconv.FormatInt(q.Since.Unix(), 10))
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
