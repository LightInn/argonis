// Package inventory liste les paquets installés sur l'hôte et dans les images
// de conteneurs, avec OSV-SCALIBR.
package inventory

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/artifact/image/layerscanning/image"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/list"
	scalibrfs "github.com/google/osv-scalibr/fs"
	scalibrlog "github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/plugin/config"
)

// Package est un paquet installé, normalisé pour OSV.
type Package struct {
	Ecosystem string // ex. "Debian:12", "npm", "Alpine:v3.20"
	Name      string // nom attendu par OSV (paquet source pour Debian/Ubuntu)
	Version   string
	PURL      string
	Location  string // fichier d'où vient le paquet (lockfile, base dpkg…)
}

// hostPaths limite le parcours de l'hôte aux bases des gestionnaires de paquets :
// un parcours complet de / serait long et inclurait /var/lib/docker.
var hostPaths = []string{
	"var/lib/dpkg",
	"lib/apk/db",
	"var/lib/rpm",
	"usr/lib/sysimage/rpm",
	"var/lib/pacman/local",
}

func init() {
	scalibrlog.SetLogger(slogAdapter{})
}

func plugins(collection string, capab *plugin.Capabilities) ([]plugin.Plugin, error) {
	exs, err := list.ExtractorsFromName(collection, &config.PluginConfig{})
	if err != nil {
		return nil, err
	}
	pl := make([]plugin.Plugin, 0, len(exs))
	for _, e := range exs {
		pl = append(pl, e)
	}
	return plugin.FilterByCapabilities(pl, capab), nil
}

// ScanHost inventorie les paquets du système monté en root (en général "/").
func ScanHost(ctx context.Context, root string) ([]Package, error) {
	capab := &plugin.Capabilities{
		OS:            plugin.OSLinux,
		Network:       plugin.NetworkOffline,
		DirectFS:      true,
		RunningSystem: root == "/",
	}
	pl, err := plugins("os", capab)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(hostPaths))
	for _, p := range hostPaths {
		paths = append(paths, strings.TrimRight(root, "/")+"/"+p)
	}
	res := scalibr.New().Scan(ctx, &scalibr.ScanConfig{
		Plugins:        pl,
		Capabilities:   capab,
		ScanRoots:      scalibrfs.RealFSScanRoots(root),
		PathsToExtract: paths,
	})
	return fromResult(res)
}

// ScanImageTarball inventorie une image enregistrée par `docker save`.
func ScanImageTarball(ctx context.Context, tarPath string) ([]Package, error) {
	img, err := image.FromTarball(tarPath, image.DefaultConfig())
	if err != nil {
		return nil, err
	}
	defer func() { _ = img.CleanUp() }()

	capab := &plugin.Capabilities{
		OS:            plugin.OSLinux,
		Network:       plugin.NetworkOffline,
		DirectFS:      false,
		RunningSystem: false,
	}
	pl, err := plugins("default", capab)
	if err != nil {
		return nil, err
	}
	res, err := scalibr.New().ScanContainer(ctx, img, &scalibr.ScanConfig{
		Plugins:      pl,
		Capabilities: capab,
	})
	if err != nil {
		return nil, err
	}
	return fromResult(res)
}

func fromResult(res *scalibr.ScanResult) ([]Package, error) {
	if res == nil {
		return nil, fmt.Errorf("inventaire: aucun résultat")
	}
	if res.Status != nil && res.Status.Status == plugin.ScanStatusFailed {
		return nil, fmt.Errorf("inventaire: %s", res.Status.FailureReason)
	}
	return Normalize(res.Inventory.Packages), nil
}

// Normalize convertit les paquets SCALIBR et retire les doublons
// (un même paquet peut être vu par plusieurs extracteurs).
func Normalize(in []*extractor.Package) []Package {
	seen := map[Package]bool{}
	var out []Package
	for _, p := range in {
		if osvutil.IsLocal(p) {
			continue
		}
		np := osvutil.ParsePackage(p)
		if np.Name == "" || np.Version == "" || np.Ecosystem.IsEmpty() {
			continue
		}
		pkg := Package{
			Ecosystem: np.Ecosystem.String(),
			Name:      np.Name,
			Version:   np.Version,
			Location:  p.Location.PathOrEmpty(),
		}
		if u := p.PURL(); u != nil {
			pkg.PURL = u.String()
		}
		if seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, pkg)
	}
	slices.SortFunc(out, func(a, b Package) int {
		return strings.Compare(a.Ecosystem+"\x00"+a.Name+"\x00"+a.Version, b.Ecosystem+"\x00"+b.Name+"\x00"+b.Version)
	})
	return out
}

// slogAdapter envoie les journaux très bavards de SCALIBR au niveau debug.
type slogAdapter struct{}

func (slogAdapter) Errorf(f string, a ...any) { slog.Debug("scalibr: " + fmt.Sprintf(f, a...)) }
func (slogAdapter) Warnf(f string, a ...any)  { slog.Debug("scalibr: " + fmt.Sprintf(f, a...)) }
func (slogAdapter) Infof(f string, a ...any)  { slog.Debug("scalibr: " + fmt.Sprintf(f, a...)) }
func (slogAdapter) Debugf(f string, a ...any) { slog.Debug("scalibr: " + fmt.Sprintf(f, a...)) }
func (slogAdapter) Error(a ...any)            { slog.Debug("scalibr: " + fmt.Sprint(a...)) }
func (slogAdapter) Warn(a ...any)             { slog.Debug("scalibr: " + fmt.Sprint(a...)) }
func (slogAdapter) Info(a ...any)             { slog.Debug("scalibr: " + fmt.Sprint(a...)) }
func (slogAdapter) Debug(a ...any)            { slog.Debug("scalibr: " + fmt.Sprint(a...)) }
