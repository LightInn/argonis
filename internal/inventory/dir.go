package inventory

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/stats"
)

// skipDirs : dossiers d'un projet qui ne disent rien de ce qui part en production. node_modules
// redit le lockfile sans ses groupes de développement ; .git ne contient pas de dépendances.
var skipDirs = regexp.MustCompile(`(^|/)(\.git|node_modules)$`)

// ScanDir inventorie les dépendances d'un dossier de projet (lockfiles, manifestes, binaires
// Go) : ce qu'`argonis check` analyse dans une CI, sans image construite.
func ScanDir(ctx context.Context, dir string) ([]Package, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	capab := &plugin.Capabilities{
		OS:            plugin.OSLinux,
		Network:       plugin.NetworkOffline,
		DirectFS:      true,
		RunningSystem: false,
	}
	exs, err := extractors(capab, langExtractors)
	if err != nil {
		return nil, err
	}
	inv, _, err := filesystem.Run(ctx, &filesystem.Config{
		Stats:        stats.NoopCollector{},
		Extractors:   exs,
		ScanRoots:    scalibrfs.RealFSScanRoots(abs),
		SkipDirRegex: skipDirs,
	})
	if err != nil {
		return nil, fmt.Errorf("inventaire de %s : %w", dir, err)
	}
	return fromPackages(inv.Packages, hostOpener(abs)), nil
}
