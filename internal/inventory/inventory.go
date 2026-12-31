// Package inventory liste les paquets installés sur l'hôte et dans les images
// de conteneurs, avec OSV-SCALIBR.
package inventory

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/google/osv-scalibr/artifact/image/layerscanning/image"
	"github.com/google/osv-scalibr/artifact/image/layerscanning/trace"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrfs "github.com/google/osv-scalibr/fs"
	scalibrlog "github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/stats"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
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
	LayerCmd string   // commande de la couche d'image qui a installé le paquet (relevance.LayerCommand)
	Reach    bool     // Go : les packages liés dans le binaire ont été analysés
	Linked   []string // Go : import paths de ce module liés dans le binaire
	Dep      string   // dépendance d'application : direct, indirect, system ("" : inconnu), voir directdeps.go
	Via      []string // dépendance indirecte : dépendances directes qui la tirent, si le lockfile le dit
	// Main : module principal d'un binaire Go (annotateGo), dont la version peut manquer
	// (« (devel) ») et se lire sur l'image (ResolveMainVersion). Pas transmis.
	Main bool
	// Path : par où elle arrive, d'après le graphe du lockfile (« strapi > @vitejs/plugin-react >
	// vite ») : le plus court chemin depuis une dépendance directe, d'exécution d'abord.
	Path string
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

// extractors construit les extracteurs voulus et ne garde que ceux que capab autorise.
func extractors(capab *plugin.Capabilities, sets ...[]newExtractor) ([]filesystem.Extractor, error) {
	routeLogs()
	cfg := &cpb.PluginConfig{}
	out := make([]filesystem.Extractor, 0, len(osExtractors)+len(langExtractors))
	for _, set := range sets {
		for _, mk := range set {
			e, err := mk(cfg)
			if err != nil {
				return nil, err
			}
			if plugin.ValidateRequirements(e, capab) == nil {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// ScanHost inventorie les paquets du système monté en root (en général "/").
func ScanHost(ctx context.Context, root string) ([]Package, error) {
	capab := &plugin.Capabilities{
		OS:            plugin.OSLinux,
		Network:       plugin.NetworkOffline,
		DirectFS:      true,
		RunningSystem: root == "/",
	}
	exs, err := extractors(capab, osExtractors)
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(hostPaths))
	for _, p := range hostPaths {
		paths = append(paths, strings.TrimRight(root, "/")+"/"+p)
	}
	roots := scalibrfs.RealFSScanRoots(root)
	inv, _, err := filesystem.Run(ctx, &filesystem.Config{
		Stats:          stats.NoopCollector{},
		Extractors:     exs,
		ScanRoots:      roots,
		PathsToExtract: paths,
	})
	if err != nil {
		return nil, fmt.Errorf("inventaire: %w", err)
	}
	return fromPackages(inv.Packages, hostOpener(root)), nil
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

// scanImage parcourt le système de fichiers final de l'image, puis retrouve la couche qui a
// installé chaque paquet (ce que faisait ScanContainer de SCALIBR, sans ses détecteurs).
func scanImage(ctx context.Context, img *image.Image) ([]Package, error) {
	defer func() { _ = img.CleanUp() }()

	capab := &plugin.Capabilities{
		OS:            plugin.OSLinux,
		Network:       plugin.NetworkOffline,
		DirectFS:      false,
		RunningSystem: false,
	}
	exs, err := extractors(capab, osExtractors, langExtractors)
	if err != nil {
		return nil, err
	}
	layers, err := img.ChainLayers()
	if err != nil {
		return nil, fmt.Errorf("couches de l'image : %w", err)
	}
	cfg := &filesystem.Config{
		Stats:      stats.NoopCollector{},
		Extractors: exs,
		ScanRoots:  []*scalibrfs.ScanRoot{{FS: img.FS()}},
	}
	inv, _, err := filesystem.Run(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("inventaire: %w", err)
	}
	trace.PopulateLayerDetails(ctx, &inv, layers, exs, cfg)
	return fromPackages(inv.Packages, fsOpener(img.FS())), nil
}

func fromPackages(found []*extractor.Package, open opener) []Package {
	pkgs := Normalize(found)
	annotateGo(pkgs, open)
	annotateDeps(pkgs, open)
	return pkgs
}

// Normalize convertit les paquets SCALIBR et retire les doublons
// (un même paquet peut être vu par plusieurs extracteurs).
func Normalize(in []*extractor.Package) []Package {
	type key struct{ eco, name, version, purl, location string }
	seen := map[key]bool{}
	layerCmds := layerCommands{}
	var out []Package
	for _, p := range in {
		if osvutil.IsLocal(p) {
			continue
		}
		np := osvutil.ParsePackage(p)
		if np.Version == "" && np.Ecosystem.String() == "Go" {
			np.Version = relevance.GoDevel // module sans version : inconnue, gardée (issue 39)
		}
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
		// Debian, Ubuntu : la version du paquet source, celle que comparent les avis (issue 38).
		pkg.Version = report.SourceVersion(pkg.Version, pkg.PURL)
		pkg.DevOnly = devOnly(p.Metadata)
		if p.LayerMetadata != nil {
			pkg.LayerCmd = layerCmds.of(p.LayerMetadata.Command)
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

// layerCommands garde ce qui sert de chaque commande de couche (relevance.LayerCommand) : une
// couche apporte souvent des centaines de paquets.
type layerCommands map[string]string

func (l layerCommands) of(raw string) string {
	cmd, ok := l[raw]
	if !ok {
		cmd = relevance.LayerCommand(raw)
		l[raw] = cmd
	}
	return cmd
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

// Littéraux du paquet, nommés une fois.
const (
	ecoNpm  = "npm"  // écosystème npm
	ecoPyPI = "PyPI" // écosystème PyPI
)
