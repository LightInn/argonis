// Package inventory liste les paquets installés sur l'hôte et dans les images
// de conteneurs, avec OSV-SCALIBR.
package inventory

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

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

	// Faits observés, pour l'analyse de pertinence (internal/relevance).
	DevOnly  bool     // tous les groupes de dépendances du lockfile sont de développement
	LayerCmd string   // commande de la couche d'image qui a installé le paquet
	Reach    bool     // Go : les packages liés dans le binaire ont été analysés
	Linked   []string // Go : import paths de ce module liés dans le binaire
	Dep      string   // dépendance d'application : direct, indirect, system ("" : inconnu), voir directdeps.go
	Via      []string // dépendance indirecte : dépendances directes qui la tirent, si le lockfile le dit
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

// routeLogs envoie les journaux de SCALIBR dans slog, une fois, avant la première analyse.
var routeLogs = sync.OnceFunc(func() { scalibrlog.SetLogger(slogAdapter{}) })

func plugins(collection string, capab *plugin.Capabilities) ([]plugin.Plugin, error) {
	routeLogs()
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
	return fromResult(res, hostOpener(root))
}

// ScanImageTarball inventorie une image enregistrée par `docker save`.
func ScanImageTarball(ctx context.Context, tarPath string) ([]Package, error) {
	v1img, err := openFastImage(tarPath)
	if err != nil {
		return nil, err
	}
	img, err := image.FromV1Image(v1img, image.DefaultConfig())
	if err != nil {
		return nil, err
	}
	return scanImage(ctx, img)
}

func scanImage(ctx context.Context, img *image.Image) ([]Package, error) {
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
	return fromResult(res, fsOpener(img.FS()))
}

func fromResult(res *scalibr.ScanResult, open opener) ([]Package, error) {
	if res == nil {
		return nil, errors.New("inventaire: aucun résultat")
	}
	if res.Status != nil && res.Status.Status == plugin.ScanStatusFailed {
		return nil, fmt.Errorf("inventaire: %s", res.Status.FailureReason)
	}
	pkgs := Normalize(res.Inventory.Packages)
	annotateGo(pkgs, open)
	annotateDeps(pkgs, open)
	return pkgs, nil
}

// Normalize convertit les paquets SCALIBR et retire les doublons
// (un même paquet peut être vu par plusieurs extracteurs).
func Normalize(in []*extractor.Package) []Package {
	type key struct{ eco, name, version, purl, location string }
	seen := map[key]bool{}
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
		pkg.DevOnly = devOnly(p.Metadata)
		if p.LayerMetadata != nil {
			pkg.LayerCmd = clipCmd(p.LayerMetadata.Command)
		}
		k := key{pkg.Ecosystem, pkg.Name, pkg.Version, pkg.PURL, pkg.Location}
		if seen[k] {
			continue
		}
		seen[k] = true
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

// devGroups sont les groupes de dépendances qui ne servent pas à l'exécution.
var devGroups = []string{"dev", "development", "test", "tests", "testing", "lint", "docs", "doc"}

// devOnly est vrai si le lockfile classe le paquet uniquement dans des groupes de développement.
func devOnly(m any) bool {
	g, ok := m.(interface{ DepGroups() []string })
	if !ok {
		return false
	}
	groups := g.DepGroups()
	if len(groups) == 0 {
		return false
	}
	for _, x := range groups {
		if !slices.Contains(devGroups, strings.ToLower(x)) {
			return false
		}
	}
	return true
}

func clipCmd(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 400 {
		return s[:400]
	}
	return s
}

// Littéraux du paquet, nommés une fois.
const (
	ecoNpm  = "npm"  // écosystème npm
	ecoPyPI = "PyPI" // écosystème PyPI
)
