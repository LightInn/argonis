package intrusion

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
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
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, fmt.Errorf("journalctl introuvable : %w", ErrUnsupported)
	}
	args := []string{"--no-pager", "--quiet", "--reverse", "--output=json", "--output-fields=MESSAGE", "--lines=" + strconv.Itoa(entries)}
	if root := strings.TrimRight(l.Root, "/"); root != "" {
		args = append(args, "--root="+root)
	}
	for _, u := range units {
		args = append(args, "--unit="+u)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // binaire système, arguments fixes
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
