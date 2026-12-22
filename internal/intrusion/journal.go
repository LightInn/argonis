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
	ctx, cancel := context.WithTimeout(ctx, JournalTimeout)
	defer cancel()
	var extra []string
	root := strings.TrimRight(l.Root, "/")
	if root != "" {
		extra = append(extra, "--root="+root)
	}
	b, err := journalctl(ctx, extra, nil, q, limit)
	if err == nil || errors.Is(err, ErrUnsupported) || errors.Is(err, ErrSlow) || ctx.Err() != nil {
		return b, err // arrêté faute de temps : relire les fichiers un à un coûterait autant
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

// JournalTimeout borne une lecture du journal : un journal énorme ou un disque lent ne doit pas
// manger le budget du passage (10 min). La lecture d'une semaine de connexions prend 1 à 3 s de
// CPU sur un journal de 4 Go, mais journalctl hérite de la priorité minimale du passage : sur un
// service plafonné à un CPU (CPUQuota=100 %) où d'autres fils tournent, il n'en reçoit que
// quelques pour cent, et dix fois plus de temps. Mesuré sur banc : 35 s avec six fils occupés et
// la mémoire du service près de MemoryHigh ; la minute d'avant ne suffisait pas sur une vraie
// machine en pleine analyse.
var JournalTimeout = 3 * time.Minute

// JournalFiles lit, avec le journalctl de l'hôte, des fichiers de journal déjà ouverts (voir
// OpenJournalFiles) : ils sont transmis au processus et rouverts par /proc/self/fd, jamais par
// leur chemin, qu'une machine lue de l'extérieur pourrait détourner entre-temps. La lecture
// est bornée comme celle de l'hôte (JournalTimeout) : sans borne, celle d'une instance Incus
// lente mangeait tout le budget du passage, et le contrôle finissait « sauté » sans dire
// pourquoi.
func JournalFiles(ctx context.Context, files []*os.File, q JournalQuery, limit int64) ([]byte, error) {
	if len(files) == 0 {
		return nil, fmt.Errorf("aucun fichier de journal : %w", ErrUnsupported)
	}
	ctx, cancel := context.WithTimeout(ctx, JournalTimeout)
	defer cancel()
	extra := make([]string, len(files))
	for i := range files {
		extra[i] = "--file=/proc/self/fd/" + strconv.Itoa(3+i)
	}
	return journalctl(ctx, extra, files, q, limit)
}

func journalctl(ctx context.Context, extra []string, files []*os.File, q JournalQuery, limit int64) ([]byte, error) {
	b, err := runJournalctl(ctx, extra, files, q, limit)
	if isRefused(err) && q.Grep != "" && ctx.Err() == nil {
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
	pctx := ctx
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
	started := time.Now()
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
	case truncated:
		return b, nil
	case werr != nil || rerr != nil:
		return nil, journalctlError(pctx, werr, rerr, stderr.String(), time.Since(started))
	}
	return b, nil
}

// refused : journalctl a répondu par une erreur (option refusée, journal illisible) ; il n'a
// été ni arrêté faute de temps, ni tué. Le texte est celui de l'erreur.
type refused struct{ error }

func (r refused) Unwrap() error { return r.error }

func isRefused(err error) bool {
	var r refused
	return errors.As(err, &r)
}

// journalctlError dit pourquoi journalctl n'a pas rendu le journal, en clair : arrêté faute de
// temps, tué par le système (mémoire du service, le plus souvent), ou son propre message.
// Jamais « signal: killed », qui ne dit ni qui ni pourquoi.
func journalctlError(ctx context.Context, werr, rerr error, stderr string, d time.Duration) error {
	took := seconds(d)
	var ee *exec.ExitError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("lecture trop longue : journalctl arrêté après %s, la machine était trop chargée ; le contrôle sera refait : %w", took, ErrSlow)
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.As(werr, &ee) && ee.ExitCode() < 0:
		return fmt.Errorf("journalctl tué par le système après %s, sans doute faute de mémoire dans le service ; le contrôle sera refait : %w", took, ErrSlow)
	case werr == nil:
		return fmt.Errorf("journalctl : %w", rerr)
	}
	if msg := strings.TrimSpace(stderr); msg != "" {
		return refused{fmt.Errorf("journalctl : %s", trunc(msg, 200))}
	}
	return refused{fmt.Errorf("journalctl : %w", werr)}
}

// seconds écrit une durée en clair : « 3 min », « 1 min 30 s », « 45 s » (arrondie à la seconde
// supérieure, jamais « 0 s »).
func seconds(d time.Duration) string {
	s := int((d + time.Second - 1) / time.Second)
	switch {
	case s < 60:
		return strconv.Itoa(max(s, 1)) + " s"
	case s%60 == 0:
		return strconv.Itoa(s/60) + " min"
	}
	return strconv.Itoa(s/60) + " min " + strconv.Itoa(s%60) + " s"
}
