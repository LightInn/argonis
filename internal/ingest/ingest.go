// Package ingest enregistre l'inventaire d'une machine (le principal ou un secondaire)
// et rattache ses conteneurs aux ressources Coolify connues.
package ingest

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	regname "github.com/google/go-containerregistry/pkg/name"

	"github.com/LightInn/argonis/internal/coolify"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// HostSource nomme la source des paquets de l'hôte. Les sources sont propres à chaque
// machine : un secondaire ne peut ni lire ni altérer l'inventaire d'une autre.
func HostSource(node string) string { return "host:" + node }

// ImageSource nomme la source des paquets d'une image, propre à la machine.
func ImageSource(node, imageID string) string { return "image:" + node + ":" + imageID }

// TargetID nomme une cible de façon stable d'un déploiement à l'autre.
func TargetID(node, kind, name string) string {
	if kind == store.KindHost {
		return node + "/host"
	}
	return node + "/container:" + StableName(name)
}

// StableName retire le suffixe horodaté d'un déploiement Coolify (voir store.StableName).
func StableName(name string) string { return store.StableName(name) }

var nodeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)

// ValidNodeName vérifie un nom de machine.
func ValidNodeName(n string) bool { return nodeName.MatchString(n) }

// MissingImages renvoie, parmi ids, les images de cette machine pas encore inventoriées.
func MissingImages(ctx context.Context, st *store.Store, node string, ids []string) ([]string, error) {
	if len(ids) > report.MaxImages*4 {
		return nil, fmt.Errorf("trop d'images (%d)", len(ids))
	}
	// Les pods d'un nœud dont le cluster est lu ailleurs ne sont pas gardés (yieldPods) : leurs
	// images ne sont pas à analyser.
	used, yielding, err := st.YieldedSources(ctx, node, time.Now())
	if err != nil {
		return nil, err
	}
	// Un secondaire plus ancien que le principal lit les images dans son propre format : lui
	// faire refaire celles qu'il a déjà envoyées ne leur apporterait rien, et retarderait de
	// toute une analyse le moment où il suit la version du principal.
	inv, err := st.NodeInventory(ctx, node)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		if yielding && !used[ImageSource(node, clip(id))] {
			continue
		}
		ok, err := st.HasSourceAt(ctx, ImageSource(node, clip(id)), inv)
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, id)
		}
	}
	return out, nil
}

// storeHostFacts enregistre ce que l'inventaire dit de l'hôte en plus de ses paquets : ses
// services, son relevé d'écoute, ses mises à jour automatiques.
func storeHostFacts(ctx context.Context, st *store.Store, host string, r *report.Report) error {
	if err := st.ReplaceServices(ctx, host, r.Services); err != nil {
		return err
	}
	if err := st.ReplaceHostListen(ctx, host, r.HostListen); err != nil {
		return err
	}
	return st.ReplaceAutoUpdates(ctx, host, r.AutoUpdates)
}

// Apply enregistre l'inventaire d'une machine.
func Apply(ctx context.Context, st *store.Store, node, role string, r report.Report) error {
	if err := validate(&r); err != nil {
		return err
	}
	r.InventoryVersion = inventoryOf(role, &r)
	if err := yieldPods(ctx, st, node, &r); err != nil {
		return err
	}
	targets, err := targetsOf(ctx, st, node, &r)
	if err != nil {
		return err
	}
	scope := ""
	if !r.DockerOK {
		scope = store.KindHost // liste des conteneurs indisponible : on garde les cibles connues
	}
	if err := st.SyncTargets(ctx, node, targets, scope); err != nil {
		return err
	}
	if err := storeHost(ctx, st, node, &r); err != nil {
		return err
	}
	if r.DockerOK { // sans liste des conteneurs, ce qu'on savait du cluster reste
		if err := st.ReplaceKubeCoverage(ctx, node, cleanKube(r.Kube)); err != nil {
			return err
		}
	}
	if err := st.ReplaceScanSources(ctx, node, report.RuntimeSourceKinds, sourcesOf(&r), true); err != nil {
		return err
	}
	return st.TouchNodeAt(ctx, node, role, r.Version, time.Duration(r.IntervalS)*time.Second, strings.Join(r.Warnings, " ; "),
		r.InventoryVersion, clipText(r.FollowError, 500))
}

// inventoryOf : le format d'inventaire d'un envoi. Le principal lit au sien ; un secondaire dit
// le sien (report.InventoryVersion), sauf avant v0.20.1 : la v0.20.0 était au format 5, une
// version plus ancienne à un format plus ancien (0 : inconnu, relu une fois la machine à jour).
func inventoryOf(role string, r *report.Report) int {
	switch {
	case role != store.RoleSecondary:
		return store.InventoryVersion
	case r.InventoryVersion > 0:
		return min(r.InventoryVersion, store.InventoryVersion)
	case update.Official(r.Version) && !update.Newer(r.Version, "v0.20.0"):
		return 5
	}
	return 0
}

// Receive enregistre l'inventaire complet d'un secondaire (Apply), puis demande au collecteur
// un rapprochement s'il change les paquets ou les cibles (store.InventoryKey) ; matched dit
// s'il l'a demandé. Le même inventaire renvoyé à chaque tour du secondaire n'en demande pas :
// chacun relançait un rapprochement complet au principal, plusieurs minutes de CPU pour rien.
func Receive(ctx context.Context, st *store.Store, node string, r report.Report) (matched bool, err error) {
	before, kerr := st.InventoryKey(ctx)
	if err := Apply(ctx, st, node, store.RoleSecondary, r); err != nil {
		return false, err
	}
	if after, err := st.InventoryKey(ctx); kerr == nil && err == nil && after == before {
		return false, nil
	}
	// Le collecteur croisera les nouveaux paquets avec OSV sous 10 s.
	if err := st.RequestScan(ctx, "match"); err != nil {
		slog.Error("demande de correspondance", "erreur", err)
	}
	return true, nil
}

// ApplyTargets enregistre l'inventaire partiel d'une machine (Inventorier.BuildOnly) : seules
// les cibles ids peuvent changer ou disparaître, les autres cibles de la machine, ses paquets
// et sa date de dernier inventaire restent tels quels.
func ApplyTargets(ctx context.Context, st *store.Store, node string, r report.Report, ids []string) error {
	if err := validate(&r); err != nil {
		return err
	}
	r.InventoryVersion = store.InventoryVersion // le principal lui-même (collector.Inventorier.BuildOnly)
	targets, err := targetsOf(ctx, st, node, &r)
	if err != nil {
		return err
	}
	host := TargetID(node, store.KindHost, "")
	mayGo := slices.DeleteFunc(slices.Clone(ids), func(id string) bool {
		// L'hôte n'est jamais absent ; sans liste des conteneurs, aucun ne l'est non plus.
		return id == host || !r.DockerOK
	})
	if err := st.SyncSomeTargets(ctx, node, targets, mayGo); err != nil {
		return err
	}
	return storeHost(ctx, st, node, &r)
}

// targetsOf enregistre les paquets du rapport et rend ses cibles.
func targetsOf(ctx context.Context, st *store.Store, node string, r *report.Report) ([]store.Target, error) {
	if err := storePackages(ctx, st, node, r); err != nil {
		return nil, err
	}
	resources, err := coolifyResources(ctx, st)
	if err != nil {
		return nil, err
	}
	var targets []store.Target
	if !r.NoHost {
		targets = append(targets, store.Target{
			ID: TargetID(node, store.KindHost, ""), Kind: store.KindHost, Name: cmp.Or(r.HostName, node), Source: HostSource(node), State: "running",
			Deploy: clipDeploy(r.HostDeploy), KernelPkgs: r.KernelPkgs, RebootRequired: r.RebootRequired, RebootPkgs: r.RebootPkgs,
			RestartServices: r.RestartServices, ContainerEngine: cleanEngine(r.ContainerEngine),
			Addresses: cleanAddrs(r.Addresses), Cloud: cleanCloud(r.Cloud), Livepatch: cleanLivepatch(r.Livepatch),
		})
	}
	for _, c := range r.Containers {
		targets = append(targets, containerTarget(node, c, resources))
	}
	return targets, nil
}

// storeHost enregistre les faits de l'hôte, puis oublie les sources que plus aucune cible
// n'utilise. Un inventaire de l'hôte en échec garde les faits précédents, comme les paquets.
func storeHost(ctx context.Context, st *store.Store, node string, r *report.Report) error {
	if !r.NoHost && r.Host.Error == "" {
		if err := storeHostFacts(ctx, st, TargetID(node, store.KindHost, ""), r); err != nil {
			return err
		}
	}
	return st.PruneSources(ctx)
}

// storePackages enregistre les paquets de l'hôte et des images. Hôte : un inventaire en
// échec conserve le précédent.
func storePackages(ctx context.Context, st *store.Store, node string, r *report.Report) error {
	switch {
	case r.NoHost:
	case r.Host.Error != "":
		if err := st.ReplacePackagesAt(ctx, HostSource(node), nil, r.Host.Error, r.InventoryVersion); err != nil {
			return err
		}
	default:
		if err := st.ReplacePackagesAt(ctx, HostSource(node), toStore(r.Host.Packages), "", r.InventoryVersion); err != nil {
			return err
		}
	}
	for id, inv := range r.Images {
		if err := storeImage(ctx, st, ImageSource(node, id), &inv, r.InventoryVersion); err != nil {
			return err
		}
	}
	return resolveDevel(ctx, st, node, r)
}

// storeImage enregistre l'inventaire d'une image et, s'il a réussi, son origine et sa commande.
func storeImage(ctx context.Context, st *store.Store, source string, inv *report.Inventory, format int) error {
	if err := st.ReplacePackagesAt(ctx, source, toStore(inv.Packages), inv.Error, format); err != nil {
		return err
	}
	if inv.Error != "" {
		return nil
	}
	if err := st.SetImageOrigin(ctx, source, inv.Source, inv.Revision); err != nil {
		return err
	}
	if err := st.SetImageVersion(ctx, source, inv.Version); err != nil {
		return err
	}
	return st.SetImageStart(ctx, source, inv.Start)
}

// containerTarget décrit un conteneur, complété par sa ressource Coolify s'il en a une.
func containerTarget(node string, c report.Container, resources []coolify.Resource) store.Target {
	t := store.Target{
		ID:          TargetID(node, store.KindContainer, c.Name),
		Kind:        store.KindContainer,
		Name:        c.Name,
		Image:       c.Image,
		ImageDigest: c.ImageDigest,
		TagMoved:    c.TagMoved,
		Source:      ImageSource(node, c.ImageID),
		State:       c.State,
		PublicPorts: c.PublicPorts,
		Addresses:   cleanAddrs(c.Addresses),
		Platform:    coolify.IsPlatform(c.Name) || c.Platform,
		Own:         c.Own,
		Built:       c.Built,
		Command:     c.Command,
		Args:        c.Args,
		Project:     c.Project,
		Deploy:      clipDeploy(c.Deploy),
	}
	res, ok := coolify.Match(c.Name, c.Labels, resources)
	if !ok {
		return t
	}
	t.CoolifyUUID, t.CoolifyName, t.CoolifyKind = res.UUID, res.Name, res.Kind
	t.CoolifyProject, t.CoolifyFQDN = res.Project, res.FQDN
	t.Project = cmp.Or(res.Project, t.Project)
	if t.Deploy != nil && t.Deploy.Runtime == report.RuntimeDocker {
		t.Deploy.Manager = report.ManagerCoolify
	}
	if res.GitRepository != "" && builtByCoolify(c.Image, res) {
		t.CoolifyGit = strings.TrimSpace(res.GitRepository + " " + res.GitBranch + " " + shortSHA(res.GitCommit))
	}
	return t
}

// builtByCoolify dit si le conteneur tourne une image construite depuis le dépôt de sa ressource.
// Une application Nixpacks, Dockerfile ou statique l'est toujours, quel que soit le nom donné à
// son image. Seul un compose (ou un build pack inconnu : service, ressource mémorisée avant ce
// champ) mêle images construites et images d'éditeur : là, le nom de l'image tranche.
func builtByCoolify(image string, res coolify.Resource) bool {
	switch res.BuildPack {
	case "", "dockercompose":
		return builtFromRepo(image, res.UUID, res.GitRepository)
	}
	return true
}

// builtFromRepo dit si l'image du conteneur est construite depuis le dépôt de sa ressource
// Coolify. Coolify nomme ses constructions d'après l'uuid de la ressource (« uuid:commit »,
// « uuid_service:commit ») ; poussée sur un registre, l'image porte le nom du dépôt ou de son
// propriétaire (« ghcr.io/moi/blog » pour « moi/blog »). Sinon la ressource lance l'image
// publiée par un éditeur (build pack « Docker Image », ou service d'un compose qui référence
// « dxflrs/garage ») : ce n'est pas un projet à reconstruire, elle se met à jour par son tag
// comme toute image utilisée telle quelle.
func builtFromRepo(image, uuid, repo string) bool {
	image = strings.ToLower(image)
	if uuid != "" && strings.HasPrefix(image, strings.ToLower(uuid)) {
		return true
	}
	name, _, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	repo = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(repo), ".git"))
	parts := strings.FieldsFunc(repo, func(r rune) bool { return r == '/' || r == ':' })
	if len(parts) < 2 {
		return false
	}
	owner, short := parts[len(parts)-2], parts[len(parts)-1]
	for _, seg := range strings.Split(name, "/") {
		if seg == owner || seg == short {
			return true
		}
	}
	return false
}

func coolifyResources(ctx context.Context, st *store.Store) ([]coolify.Resource, error) {
	rs, err := st.CoolifyResources(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]coolify.Resource, len(rs))
	for i, r := range rs {
		out[i] = coolify.Resource{
			ID: r.ID, UUID: r.UUID, Name: r.Name, Kind: r.Kind, Project: r.Project, FQDN: r.FQDN,
			Status: r.Status, GitRepository: r.GitRepository, GitBranch: r.GitBranch, GitCommit: r.Git, BuildPack: r.BuildPack,
		}
	}
	return out, nil
}

// validImage : le nom d'image d'un conteneur, s'il en est un (go-containerregistry l'accepte),
// sinon vide. Il finit dans les commandes proposées (docker pull, docker build -t) : un secondaire
// ne doit pas pouvoir y glisser autre chose qu'une référence d'image.
func validImage(ref string) string {
	if ref == "" {
		return ""
	}
	if _, err := regname.ParseReference(ref); err != nil {
		return ""
	}
	return ref
}

// validTags : les tags locaux d'une image envoyés par un secondaire, bornés, chacun une référence
// d'image valide (ils ne servent qu'à lire une version, voir resolveDevel).
func validTags(tags []string) []string {
	var out []string
	for _, t := range tags[:min(len(tags), maxRepoTags)] {
		if t = validImage(clip(t)); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// maxRepoTags : tags locaux gardés par conteneur.
const maxRepoTags = 16

// validate borne la taille d'un envoi et tronque les champs trop longs.
func validate(r *report.Report) error {
	if len(r.Containers) > report.MaxContainers {
		return fmt.Errorf("trop de conteneurs (%d)", len(r.Containers))
	}
	if len(r.Images) > report.MaxImages {
		return fmt.Errorf("trop d'images (%d)", len(r.Images))
	}
	if len(r.Host.Packages) > report.MaxPackagesPerInv {
		return fmt.Errorf("trop de paquets sur l'hôte (%d)", len(r.Host.Packages))
	}
	images := make(map[string]report.Inventory, len(r.Images))
	for id, inv := range r.Images {
		if len(inv.Packages) > report.MaxPackagesPerInv {
			return fmt.Errorf("trop de paquets dans l'image %s", clip(id))
		}
		clipInv(&inv)
		images[clip(id)] = inv
	}
	r.Images = images
	clipInv(&r.Host)
	for i := range r.Containers {
		c := &r.Containers[i]
		c.Name, c.Image, c.ImageID, c.State, c.Project = clip(c.Name), clip(c.Image), clip(c.ImageID), clip(c.State), clip(c.Project)
		c.ImageDigest = clip(c.ImageDigest)
		c.Image = validImage(c.Image)
		c.RepoTags = validTags(c.RepoTags)
		if len(c.PublicPorts) > 64 {
			c.PublicPorts = c.PublicPorts[:64]
		}
		for j := range c.PublicPorts {
			c.PublicPorts[j] = clip(c.PublicPorts[j])
		}
	}
	r.HostName, r.Version = clip(r.HostName), clip(r.Version)
	if len(r.KernelPkgs) > report.MaxKernelPkgs {
		r.KernelPkgs = r.KernelPkgs[:report.MaxKernelPkgs]
	}
	for i := range r.KernelPkgs {
		r.KernelPkgs[i] = clip(r.KernelPkgs[i])
	}
	r.RebootPkgs = clipNames(r.RebootPkgs, report.MaxRebootPkgs)
	r.RestartServices = clipNames(r.RestartServices, report.MaxRestart)
	clipServices(r)
	if len(r.Warnings) > report.MaxWarnings {
		r.Warnings = r.Warnings[:report.MaxWarnings]
	}
	for i := range r.Warnings {
		r.Warnings[i] = clip(r.Warnings[i])
	}
	return nil
}

func clipInv(inv *report.Inventory) {
	inv.Error = clip(inv.Error)
	for i := range inv.Packages {
		p := &inv.Packages[i]
		p.Ecosystem, p.Name, p.Version, p.PURL, p.Location = clip(p.Ecosystem), clip(p.Name), clip(p.Version), clip(p.PURL), clip(p.Location)
		p.LayerCmd = clip(p.LayerCmd)
		switch p.Dep {
		case "", "direct", "indirect", "system":
		default:
			p.Dep = ""
		}
		if len(p.Via) > 5 {
			p.Via = p.Via[:5]
		}
		for j := range p.Via {
			p.Via[j] = clip(p.Via[j])
		}
		if len(p.Linked) > report.MaxLinkedPaths {
			p.Linked = p.Linked[:report.MaxLinkedPaths]
		}
		for j := range p.Linked {
			p.Linked[j] = clip(p.Linked[j])
		}
	}
}

// clipNames garde au plus n noms de paquets ou d'unités systemd, et seulement ceux qui en ont la
// forme : ils sont écrits dans des commandes et rangés un par ligne.
func clipNames(names []string, n int) []string {
	out := names[:0]
	for _, v := range names {
		if len(out) < n && unitName(v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// unitName : un nom de paquet Debian ou d'unité systemd (lettres, chiffres, « @._+:-\ »).
func unitName(s string) bool {
	if s == "" || len(s) > 256 || s[0] == '-' {
		return false
	}
	for _, c := range s {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("@._+:-\\", c)
		if !ok {
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > report.MaxFieldLen {
		return s[:report.MaxFieldLen]
	}
	return s
}

func shortSHA(s string) string {
	switch {
	case s == "" || s == "HEAD":
		return ""
	case len(s) > 12:
		return "@" + s[:12]
	}
	return "@" + s
}

func toStore(pkgs []report.Package) []store.Pkg {
	out := make([]store.Pkg, len(pkgs))
	for i, p := range pkgs {
		out[i] = store.Pkg{
			// Un secondaire plus ancien envoie encore la version du paquet binaire : la PURL a celle
			// de son paquet source (report.SourceVersion).
			Ecosystem: p.Ecosystem, Name: p.Name, Version: report.SourceVersion(p.Version, p.PURL), PURL: p.PURL, Location: p.Location,
			DevOnly: p.DevOnly, LayerCmd: p.LayerCmd, Reach: p.Reach, Linked: p.Linked, Dep: p.Dep, Via: p.Via, Path: p.Path,
		}
	}
	return out
}

// clipDeploy borne ce qu'envoie un secondaire : des noms courts, rien d'autre.
func clipDeploy(d *report.Deploy) *report.Deploy {
	if d == nil {
		return nil
	}
	c := *d
	for _, f := range []*string{
		&c.Runtime, &c.Manager, &c.Cluster, &c.Namespace, &c.Workload, &c.Container, &c.Chart, &c.ChartVersion,
		&c.Release, &c.ComposeProject, &c.ComposeDir, &c.Service, &c.ComposeVersion, &c.Instance, &c.IncusProject,
	} {
		if len(*f) > 256 {
			*f = (*f)[:256]
		}
		*f = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, *f)
	}
	c.PullSecrets = cleanSecretNames(d.PullSecrets)
	// Repris dans une commande (kubectl -n espace edit helmchart nom) : deux noms Kubernetes.
	if ns, name, ok := strings.Cut(d.HelmChart, "/"); !ok || !kubeNodeName.MatchString(ns) || !kubeNodeName.MatchString(name) {
		c.HelmChart = ""
	}
	// Repris de même (kubectl -n espace edit genre.groupe nom).
	if kind, name, ok := strings.Cut(d.Owner, "/"); !ok || !kubeKind.MatchString(kind) || !kubeNodeName.MatchString(name) {
		c.Owner = ""
	}
	return guestNames(&c)
}

// cleanSecretNames : des noms de secret Kubernetes (sous-domaine DNS), huit au plus ; repris
// dans une commande proposée, tout autre texte est écarté.
func cleanSecretNames(names string) string {
	var out []string
	for n := range strings.SplitSeq(names, ",") {
		if len(out) < 8 && len(n) <= 253 && kubeNodeName.MatchString(n) {
			out = append(out, n)
		}
	}
	return strings.Join(out, ",")
}

// guestNames : les noms d'invité d'un secondaire finissent dans la commande proposée (incus exec
// --project p instance, pct exec vmid) : un nom qui n'en est pas un fait oublier où la cible
// est déployée (la commande redevient celle de la machine elle-même).
func guestNames(d *report.Deploy) *report.Deploy {
	valid := report.ValidIncusInstance
	if d.Runtime == report.RuntimeProxmox {
		valid = report.ValidVMID
	}
	badInstance := d.Instance != "" && !valid(d.Instance)
	badProject := d.IncusProject != "" && !report.ValidIncusProject(d.IncusProject)
	guest := d.Runtime == report.RuntimeIncusHost || d.Runtime == report.RuntimeProxmox
	if guest && (badInstance || badProject || d.Instance == "") {
		return nil
	}
	if badInstance || badProject {
		d.Instance, d.IncusProject = "", ""
	}
	if d.InstanceType != report.InstanceContainer && d.InstanceType != report.InstanceVM {
		d.InstanceType = ""
	}
	return d
}

// clipServices borne les services envoyés par un secondaire et rejette ceux qui ne passent pas
// la vérification du catalogue (leurs noms de paquets finissent dans les commandes proposées).
func clipServices(r *report.Report) {
	if len(r.Services) > report.MaxServices {
		r.Services = r.Services[:report.MaxServices]
	}
	kept := r.Services[:0]
	for _, v := range r.Services {
		if len(v.Listen) > report.MaxServiceListen {
			v.Listen = v.Listen[:report.MaxServiceListen]
		}
		if len(v.Binaries) > report.MaxServiceBins {
			v.Binaries = v.Binaries[:report.MaxServiceBins]
		}
		if v.State != services.StateRunning && v.State != services.StateStopped {
			v.State = ""
		}
		if v.Package != "" || !services.ValidExe(v.Exe) {
			v.Exe = "" // information seulement : un chemin étrange s'oublie, le service reste
		}
		v.Config = services.CleanConfig(v.Name, v.Config) // emplacements affichés et risques du produit seulement
		v.Backup = services.CleanBackup(v.Name, v.Backup)
		if services.Valid(v) {
			kept = append(kept, v)
		}
	}
	r.Services = kept
	clipListen(r)
	clipAutoUpdates(r, time.Now())
}

// clipAutoUpdates borne ce qu'un secondaire dit de ses mises à jour automatiques : un outil
// inconnu l'efface, une date à venir devient inconnue, la liste des paquets en attente est
// bornée et ne garde que des noms valides.
func clipAutoUpdates(r *report.Report, now time.Time) {
	a := r.AutoUpdates
	if a == nil {
		return
	}
	if a.Tool != report.AutoAPT && a.Tool != report.AutoDNF {
		r.AutoUpdates = nil
		return
	}
	if a.LastRun.After(now.Add(time.Hour)) {
		a.LastRun = time.Time{}
	}
	if len(a.Pending) > report.MaxAutoPending {
		a.Pending = a.Pending[:report.MaxAutoPending]
	}
	a.Pending = slices.DeleteFunc(a.Pending, func(s string) bool { return !services.ValidName(s) })
}

// clipListen borne le relevé d'écoute d'un secondaire ; un nom de paquet invalide ou une
// liste tronquée le rendent incomplet (écoute inconnue : rien n'est masqué de ce fait).
func clipListen(r *report.Report) {
	l := r.HostListen
	if l == nil {
		return
	}
	if len(l.Sources) > report.MaxListenSources {
		l.Sources, l.Complete = l.Sources[:report.MaxListenSources], false
	}
	kept := l.Sources[:0]
	for _, s := range l.Sources {
		if services.ValidName(s) {
			kept = append(kept, s)
		} else {
			l.Complete = false
		}
	}
	l.Sources = kept
	admin := l.Admin[:0]
	for _, x := range l.Admin {
		if services.ValidAdminListen(x) && len(admin) < services.MaxAdminListens {
			admin = append(admin, x)
		}
	}
	l.Admin = admin
}

// cleanAddrs : les adresses envoyées par un secondaire, bornées et réécrites (une valeur
// illisible est oubliée). Les publiques passent d'abord : la borne ne coupe que des privées.
func cleanAddrs(in []string) []string {
	var out []string
	for _, public := range []bool{true, false} {
		for _, s := range in {
			a, err := netip.ParseAddr(s)
			if err != nil || services.PublicIP(a) != public || len(out) == services.MaxAddrs {
				continue
			}
			if s = a.Unmap().String(); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out
}

var livepatchRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// cleanLivepatch : les noms de correctifs à chaud envoyés par une machine, bornés.
func cleanLivepatch(names []string) string {
	var out []string
	for _, n := range names {
		if livepatchRe.MatchString(n) && len(out) < 16 {
			out = append(out, n)
		}
	}
	return strings.Join(out, ",")
}

// cleanCloud : le cloud envoyé par un secondaire, s'il est connu ("" sinon).
func cleanCloud(c string) string {
	if !services.ValidCloud(c) {
		return ""
	}
	return c
}

// cleanEngine : le moteur de conteneurs envoyé par un secondaire, s'il est connu ("" sinon).
func cleanEngine(e string) string {
	if !services.ValidEngine(e) {
		return ""
	}
	return e
}
