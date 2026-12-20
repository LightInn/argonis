//go:build !linux

package intrusion

import (
	"fmt"
	"os"
)

// OpenJournalFiles n'est disponible que sous Linux.
func OpenJournalFiles(string) ([]*os.File, error) {
	return nil, fmt.Errorf("lecture du journal d'une autre machine : %w", ErrUnsupported)
}
