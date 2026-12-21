package collector

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/autoupdate"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/scanerr"
	"github.com/LightInn/argonis/internal/services"
)

// Runtime est un moteur qui exécute des conteneurs : Docker, ou un cluster Kubernetes.
type Runtime interface {
	Containers(ctx context.Context) ([]docker.Container, error)
	SaveImage(ctx context.Context, imageID, dir string) (string, error)
}

// Inventorier dresse l'inventaire d'une machine. Le principal et les secondaires
// utilisent le même code ; seul le destinataire du rapport change.
type Inventorier struct {
	Runtime  Runtime // moteur de conteneurs (Docker, Kubernetes) ; nil : pas de conteneurs
	HostRoot string
	HostName string
	TmpDir   string
	// SkipHost : ne pas inventorier l'hôte (Argonis tourne dans un pod de Kubernetes :
	// le système de fichiers vu est celui de son image, pas celui du nœud).
	SkipHost bool
	// OwnImages : motifs (« ghcr.io/moi/* ») des images que vous développez. Leurs
	// failles restent toutes en avant ; les autres images sont « utilisées telles quelles ».
	OwnImages []string
	// HostDeploy : l'hôte est une instance (Incus…), ce qui change la commande de mise à jour.
	HostDeploy *report.Deploy
	// Guest : pour un invité (instance Incus, conteneur Proxmox), le /proc de son init vu de
	// l'hôte (« /proc/4242 », prouvé être le sien). Ses services et ses ports se lisent dans le
	// /proc de l'hôte, rapportés à cet init ; ses fichiers sous sa racine (/proc/4242/root),
	// par rootfs. nil, ou "" rendu : illisible d'ici (machine virtuelle, init non prouvé), leur
	// état est alors inconnu, jamais pris à l'hôte.
	Guest func() string

	// ImageTimeout : durée maximale de l'export et de l'analyse d'une image (0 : ImageTimeout).
	ImageTimeout time.Duration

	// Engines, quand il est donné, relit les moteurs de la machine avant chaque inventaire :
	// Docker ou k3s installés après le démarrage d'Argonis sont lus dès l'analyse suivante. Il
	// ne vaut que pour la machine elle-même, jamais pour ses instances (base des sources).
	Engines func(ctx context.Context) Engines

	// OnSources reçoit le relevé des moteurs de conteneurs dès leur liste, avant l'analyse des
	// images (nil : aucun) : le principal le montre au fil de l'eau pendant la première analyse.
	OnSources func(ctx context.Context, sources []report.Source)

	// Remplaçables dans les tests.
	ScanHost  func(ctx context.Context, root string) ([]inventory.Package, error)
	ScanImage func(ctx context.Context, tarPath string) ([]inventory.Package, error)
}

// Engines : les moteurs de conteneurs d'une machine, tels que relus avant un inventaire.
type Engines struct {
	Runtime    Runtime        // nil : aucun moteur lu
	HostDeploy *report.Deploy // la machine est un nœud d'un cluster (k3s) : son rattachement
	// Off : les sources présentes sur la machine que la configuration coupe (report.Source.Off),
	// toutes sortes confondues ; l'inventaire n'en garde que les moteurs de conteneurs.
	Off []report.Source
}

// ImageTimeout : au-delà, l'analyse d'une image est abandonnée. Les plus grosses images vues
// prennent deux minutes ; vingt laissent de la marge à une machine chargée.
const ImageTimeout = 20 * time.Minute

// MissingFunc renvoie, parmi les images données, celles que le principal n'a pas encore.
type MissingFunc func(ctx context.Context, imageIDs []string) ([]string, error)

// Build inventorie l'hôte et les conteneurs. Seules les images que missing désigne
// sont exportées et analysées. Les problèmes non bloquants vont dans Warnings.
func (iv *Inventorier) Build(ctx context.Context, missing MissingFunc) (report.Report, error) {
	return iv.build(ctx, missing, part{host: !iv.SkipHost, containers: true})
}

// part : ce qu'un inventaire lit de la machine. keep nil : tous les conteneurs.
type part struct {
	host, containers bool
	keep             func(name string) bool
}

// BuildOnly inventorie une partie de la machine (revérification d'un geste) : l'hôte si host,
// et les conteneurs dont keep accepte le nom (keep nil : aucun, leur liste n'est pas lue).
// Le rapport ne décrit que cela : il s'enregistre avec ingest.ApplyTargets, jamais Apply.
func (iv *Inventorier) BuildOnly(ctx context.Context, missing MissingFunc, host bool, keep func(name string) bool) (report.Report, error) {
	return iv.build(ctx, missing, part{host: host && !iv.SkipHost, containers: keep != nil, keep: keep})
}

// build : Build, ou la partie p de la machine (BuildOnly).
func (iv *Inventorier) build(ctx context.Context, missing MissingFunc, p part) (report.Report, error) {
	off := iv.refreshEngines(ctx)
	r := report.Report{HostName: iv.HostName, HostDeploy: iv.HostDeploy, Images: map[string]report.Inventory{}}
	if r.HostName == "" {
		r.HostName, _ = os.Hostname()
	}
	if !p.host {
		r.NoHost = true
	} else if err := iv.host(ctx, &r); err != nil {
		return r, err
	}
	if iv.Runtime == nil || !p.containers {
		r.DockerOK = true
		if p.keep == nil && p.containers && iv.Engines != nil {
			iv.relay(ctx, &r, off) // aucun moteur lu : seulement ceux que la configuration coupe
		}
		return r, nil
	}
	containers, err := iv.Runtime.Containers(ctx)
	if w, ok := iv.Runtime.(warner); ok {
		r.Warnings = append(r.Warnings, w.Warnings()...) // déjà au journal du moteur
	}
	if err == nil {
		r.Kube = kubeCluster(ctx, iv.Runtime)
	}
	if p.keep == nil { // une relecture de quelques cibles ne dit rien des sources
		iv.relay(ctx, &r, append(runtimeSources(iv.Runtime, containers, err, r.Kube), off...))
	}
	if err != nil {
		// Sans liste, les cibles existantes sont conservées telles quelles.
		warnf(&r, "%v", err)
		return r, nil
	}
	if p.keep != nil {
		containers = slices.DeleteFunc(containers, func(c docker.Container) bool { return !p.keep(c.Name) })
	}
	r.DockerOK = true
	byImage, ids := iv.containers(&r, containers)
	todo, err := missing(ctx, ids)
	if err != nil {
		return r, fmt.Errorf("liste des images à analyser: %w", err)
	}
	err = iv.images(ctx, &r, byImage, todo) // avant de rendre r : il y ajoute ses avertissements
	return r, err
}

// refreshEngines relit les moteurs de la machine (Engines) et rend les moteurs de conteneurs
// présents que la configuration coupe.
func (iv *Inventorier) refreshEngines(ctx context.Context) []report.Source {
	if iv.Engines == nil {
		return nil
	}
	e := iv.Engines(ctx)
	iv.Runtime, iv.HostDeploy = e.Runtime, e.HostDeploy
	return runtimeOff(e.Off)
}

// relay pose le relevé des moteurs dans le rapport et le transmet à OnSources.
func (iv *Inventorier) relay(ctx context.Context, r *report.Report, ss []report.Source) {
	r.Sources = ss
	if iv.OnSources != nil {
		iv.OnSources(ctx, ss)
	}
}

// warnf note un problème non bloquant dans le rapport et le journal.
func warnf(r *report.Report, format string, a ...any) {
	w := fmt.Sprintf(format, a...)
	slog.Warn(w)
	r.Warnings = append(r.Warnings, w)
}

// guest : la machine inventoriée est un invité de l'hôte (instance Incus, conteneur Proxmox).
func (iv *Inventorier) guest() bool {
	d := iv.HostDeploy
	return d != nil && (d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox)
}

// host inventorie l'hôte et son noyau en cours ; un échec n'est qu'un avertissement (le
// principal garde alors l'inventaire précédent), sauf à l'arrêt.
func (iv *Inventorier) host(ctx context.Context, r *report.Report) error {
	scanHost := iv.ScanHost
	if scanHost == nil {
		scanHost = inventory.ScanHost
	}
	progress(ctx, PhaseHost, "", 0, 0)
	pkgs, err := scanHost(ctx, iv.HostRoot)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		warnf(r, "inventaire de l'hôte: %v", err)
		r.Host.Error = err.Error()
		return nil
	}
	r.Host.Packages = toReport(pkgs)
	k := inventory.RunningKernel(iv.HostRoot)
	r.KernelPkgs = k.Packages
	if !iv.guest() {
		// Un invité (instance Incus, conteneur Proxmox) est lu depuis son hôte : HostRoot montre
		// le /proc, le noyau et /run de l'hôte, pas les siens. Ses redémarrages ne se lisent pas d'ici.
		r.RebootRequired, r.RebootPkgs = k.RebootRequired, k.RebootPkgs
		r.RestartServices = inventory.StaleServices(iv.HostRoot)
		// Celles de l'espace réseau du collecteur, qui est aussi celui des sockets lus.
		r.Addresses = services.ReadAddrs(path.Join(iv.HostRoot, "proc"))
		r.Cloud = services.Cloud(iv.HostRoot)
	}
	m, ok := iv.machine()
	if !ok {
		r.Services = services.Detect(r.Host.Packages, nil, false)
		r.ContainerEngine = services.Engine(r.Host.Packages, nil, false)
		return nil
	}
	if iv.guest() {
		// Les adresses de l'invité, dans l'espace réseau de son init : sur un pont privé, un
		// service qui écoute sur 0.0.0.0 n'est qu'à vérifier, pas exposé.
		r.Addresses = services.ReadAddrs(filepath.Join(m.proc, m.init))
	}
	r.Services, r.ContainerEngine = hostServices(m, r.Host.Packages)
	r.HostListen = hostListen(m, r.Host.Packages)
	r.AutoUpdates = autoupdate.Read(m.root, r.Host.Packages)
	return nil
}

// machineFiles : où lire les services d'une machine inventoriée.
type machineFiles struct {
	root string // la racine de ses fichiers, lue par rootfs
	proc string // le /proc où lire ses processus : toujours celui de l'hôte
	init string // son processus de référence dans proc ("" : l'hôte)
}

// machine : où lire les services, les ports et les mises à jour automatiques de la machine
// inventoriée. Ceux d'un invité ne sont jamais ceux de l'hôte : les siens, ou rien (ok faux).
func (iv *Inventorier) machine() (machineFiles, bool) {
	if !iv.guest() {
		return machineFiles{root: iv.HostRoot, proc: filepath.Join(iv.HostRoot, "proc")}, true
	}
	if iv.Guest == nil {
		return machineFiles{}, false
	}
	p := iv.Guest()
	if p == "" {
		return machineFiles{}, false
	}
	return machineFiles{root: filepath.Join(p, "root"), proc: filepath.Dir(p), init: filepath.Base(p)}, true
}

// containers décrit les conteneurs et rend leurs images distinctes (une par condensat).
func (iv *Inventorier) containers(r *report.Report, containers []docker.Container) (byImage map[string]docker.Container, ids []string) {
	byImage = map[string]docker.Container{}
	for _, c := range containers {
		project, platform := ProjectOf(c.Labels)
		r.Containers = append(r.Containers, report.Container{
			Name: c.Name, Image: c.Image, ImageID: c.ImageID, ImageDigest: c.Digest, TagMoved: c.TagMoved, State: c.State, Labels: coolifyLabels(c.Labels), PublicPorts: c.PublicPorts, Addresses: c.Addresses,
			Own: c.Own || c.Built || matchesAny(iv.OwnImages, c.Image) || PrivateImage(c.Image), Built: c.Built, Project: project, Platform: platform,
			Deploy:  bundled(DeployOf(c.Labels), c.Labels),
			Command: c.Command, Args: c.Args,
		})
		if _, ok := byImage[c.ImageID]; !ok && c.ImageID != "" {
			byImage[c.ImageID] = c
			ids = append(ids, c.ImageID)
		}
	}
	return byImage, ids
}

// images exporte et analyse les images à faire ; une image illisible n'arrête pas les autres.
func (iv *Inventorier) images(ctx context.Context, r *report.Report, byImage map[string]docker.Container, todo []string) error {
	scanImage := iv.ScanImage
	if scanImage == nil {
		scanImage = inventory.ScanImageTarball
	}
	refs := imageRefs(r.Containers)
	for n, id := range todo {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c := byImage[id]
		progress(ctx, PhaseImages, c.Image, n, len(todo))
		pkgs, origin, err := iv.scanImage(ctx, c, refs[id], scanImage)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			err = scanerr.Wrap(err) // la cause se lit dans le texte (base, secondaires)
			warnf(r, "image %s (%s): %v", c.Image, c.Name, err)
			r.Images[id] = report.Inventory{Error: err.Error()}
			continue
		}
		r.Images[id] = report.Inventory{Packages: toReport(pkgs), Source: origin.source, Revision: origin.revision, Start: origin.start}
	}
	return nil
}

// imageOrigin : le dépôt et le commit d'où une image est construite (étiquettes OCI), et ce
// qu'elle lance par défaut.
type imageOrigin struct {
	source, revision string
	version          string // étiquette OCI de la version livrée (ResolveMainVersion)
	start            *report.ImageStart
}

// readImageOrigin lit la configuration de l'image exportée ; les scripts de son package.json,
// seulement quand sa commande (celle de l'image, ou celle du conteneur) passe par un lanceur
// de scripts : lire un fichier de l'image parcourt ses couches.
func readImageOrigin(tar string, c docker.Container) imageOrigin {
	cfg := inventory.ReadImageConfig(tar)
	o := imageOrigin{source: cfg.Source, revision: cfg.Revision, version: cfg.Version}
	if len(cfg.Entrypoint)+len(cfg.Cmd) == 0 && cfg.WorkDir == "" {
		return o
	}
	o.start = &report.ImageStart{Entrypoint: cfg.Entrypoint, Cmd: cfg.Cmd, WorkDir: cfg.WorkDir}
	if relevance.UsesScripts(cfg.Entrypoint, cfg.Cmd, c.Command, c.Args) {
		o.start.Scripts = inventory.ImageScripts(tar, cfg.WorkDir)
	}
	return o
}

func (iv *Inventorier) scanImage(ctx context.Context, c docker.Container, refs []string,
	scan func(context.Context, string) ([]inventory.Package, error),
) ([]inventory.Package, imageOrigin, error) {
	slog.Info("inventaire d'image", "image", c.Image, "id", c.ImageID)
	if err := os.MkdirAll(iv.TmpDir, 0o700); err != nil {
		return nil, imageOrigin{}, err
	}
	// Une image qui ne finit pas (export bloqué, analyse sans fin sous la borne mémoire) ne doit
	// pas retenir tout le tour : passé le délai elle est notée en erreur, et les autres passent.
	limit := iv.ImageTimeout
	if limit <= 0 {
		limit = ImageTimeout
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	pkgs, origin, err := iv.exportAndScan(ctx, c, refs, scan)
	if err != nil && parent.Err() == nil && ctx.Err() != nil {
		return nil, imageOrigin{}, fmt.Errorf("%w après %s (image trop lourde pour la mémoire allouée au service, ou export bloqué)", scanerr.ErrTimeout, limit)
	}
	return pkgs, origin, err
}

// exportAndScan exporte l'image dans un fichier temporaire, l'analyse, puis supprime le fichier.
// Il lit aussi, dans sa configuration, d'où elle est construite (étiquettes OCI). refs : toutes
// les références sous lesquelles l'image tourne (imageRefs).
func (iv *Inventorier) exportAndScan(ctx context.Context, c docker.Container, refs []string,
	scan func(context.Context, string) ([]inventory.Package, error),
) ([]inventory.Package, imageOrigin, error) {
	tar, err := iv.Runtime.SaveImage(ctx, c.ImageID, iv.TmpDir)
	if err != nil {
		return nil, imageOrigin{}, err
	}
	defer func() {
		if err := os.Remove(tar); err != nil {
			slog.Warn("export d'image non supprimé", "fichier", tar, "err", err)
		}
	}()
	o := readImageOrigin(tar, c)
	pkgs, err := scan(ctx, tar)
	// Le module principal d'un binaire Go sans version prend celle de l'image (issue 39), lue
	// sur toutes ses références, pas seulement sur le conteneur qui a servi à l'exporter.
	inventory.ResolveMainVersion(pkgs, refs, o.source, o.version)
	return pkgs, o, err
}

// imageRefs : par image (identifiant), les références distinctes sous lesquelles ses conteneurs
// tournent, triées : la version lue dessus ne dépend pas de l'ordre des conteneurs.
func imageRefs(cs []report.Container) map[string][]string {
	refs := map[string][]string{}
	for _, c := range cs {
		if c.ImageID != "" && c.Image != "" && !slices.Contains(refs[c.ImageID], c.Image) {
			refs[c.ImageID] = append(refs[c.ImageID], c.Image)
		}
	}
	for _, r := range refs {
		slices.Sort(r)
	}
	return refs
}

// coolifyLabels ne garde que les labels utiles au rattachement : les autres peuvent
// contenir des valeurs de configuration qui n'ont pas à quitter la machine.
func coolifyLabels(in map[string]string) map[string]string {
	var out map[string]string
	for _, k := range []string{"coolify.applicationId", "coolify.serviceId", "coolify.name", "coolify.type"} {
		if v, ok := in[k]; ok {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

func toReport(pkgs []inventory.Package) []report.Package {
	out := make([]report.Package, len(pkgs))
	for i, p := range pkgs {
		out[i] = report.Package{
			Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, PURL: p.PURL, Location: p.Location,
			DevOnly: p.DevOnly, LayerCmd: p.LayerCmd, Reach: p.Reach, Linked: p.Linked, Dep: p.Dep, Via: p.Via, Path: p.Path,
		}
	}
	return out
}

// matchesAny indique si l'image correspond à l'un des motifs (« ghcr.io/moi/* »). Le tag
// est ignoré, et un motif sans « / » vaut pour le nom court (« mon-app »).
func matchesAny(patterns []string, image string) bool {
	name := image
	if i := strings.LastIndex(name, "@"); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
		if strings.HasSuffix(p, "*") && strings.HasPrefix(name, strings.TrimSuffix(p, "*")) {
			return true // « ghcr.io/moi/* » couvre aussi les sous-chemins
		}
	}
	return false
}

// hostServices reconnaît les services installés sur la machine (bases de données, serveurs
// web…), leur état et leurs adresses d'écoute, lus dans le /proc de l'hôte, et cherche la
// sauvegarde de ses bases sous sa racine.
func hostServices(m machineFiles, pkgs []report.Package) (svcs []report.Service, engine string) {
	procs, ok := services.ReadProcOf(m.proc, m.init, m.root)
	root := m.root
	svcs = services.Detect(pkgs, procs, ok)
	var confs []string
	for i := range svcs {
		svcs[i].Config = services.ReadConfig(root, svcs[i], services.ArgsOf(svcs[i].Name, procs))
		if c := svcs[i].Config; c != nil {
			confs = append(confs, c.Files...)
		}
	}
	if slices.ContainsFunc(svcs, func(s report.Service) bool { return slices.Contains(services.BackupProducts, s.Name) }) {
		bk := services.FindBackups(root, confs, time.Now())
		for i := range svcs {
			svcs[i].Backup = bk.For(svcs[i])
		}
	}
	return svcs, services.Engine(pkgs, procs, ok)
}

// hostListen relève les paquets de l'hôte qui écoutent sur le réseau (voir
// services.ListenSources) ; nil quand /proc est illisible.
func hostListen(m machineFiles, pkgs []report.Package) *report.Listen {
	ls, ok := services.ReadListenersOf(m.proc, m.init, m.root)
	if !ok {
		return nil
	}
	sources, complete := services.ListenSources(ls, m.root, pkgs, relevance.DaemonSource)
	return &report.Listen{Complete: complete, Sources: sources, Admin: services.AdminListens(ls)}
}
