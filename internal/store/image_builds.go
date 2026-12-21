package store

import (
	"cmp"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Qui reconstruit une image. Un geste de reconstruction ou de fin de support nomme ses images ;
// sur un cluster partagé, le responsable de plateforme ne sait pas pour autant qui les construit
// ni dans quel dépôt. Chaque image que vous construisez y porte donc sa source (étiquette OCI
// org.opencontainers.image.source, à défaut le dépôt de Coolify) et le dossier de ses cibles : le
// geste se lit équipe par équipe. Quand le dépôt est connecté et que son Dockerfile a une ligne FROM
// à monter, cette ligne rejoint les déclarations du geste (Action.Declared) : son lien, et la PR
// qu'Argonis sait ouvrir.

// ActionBuild : une image que vous construisez, touchée par un geste de reconstruction ou de fin de
// support.
type ActionBuild struct {
	Image   string   // l'image, sans tag (le nom de la cible pour une image sans nom)
	Targets []string // les cibles qui la font tourner, triées
	Folder  string   // le dossier de ses cibles ("" : aucun ; le premier vu s'il y en a plusieurs)
	// Repo : le dépôt d'où elle est construite, tel qu'on le lit (« forge.exemple.fr/paiement/api ») ;
	// RepoURL : son adresse web (https). Vides : Argonis ne le sait pas (pas d'étiquette de source).
	Repo, RepoURL string
	Revision      string // le commit construit (étiquette org.opencontainers.image.revision), "" : inconnu
	// Labeled : le dépôt vient de l'étiquette OCI de l'image ; faux : de la ressource Coolify.
	Labeled bool
	// Connected : ce dépôt est connecté à Argonis (suivi des versions, PR).
	Connected bool
	// Dockerfile : sa ligne FROM à monter, dans le dépôt connecté (nil : aucune connue). Elle est
	// aussi dans Action.Declared, d'où la PR s'ouvre.
	Dockerfile *ActionDecl

	local bool // construite sur la machine qui la fait tourner, sans registre : on sait d'où
}

// ShortRevision : le commit en sept caractères, comme le montrent les forges.
func (b *ActionBuild) ShortRevision() string {
	if len(b.Revision) == 40 && strings.Trim(strings.ToLower(b.Revision), "0123456789abcdef") == "" {
		return b.Revision[:7]
	}
	return b.Revision
}

// buildKind : les gestes qui reconstruisent vos images.
func buildKind(kind string) bool { return kind == ActRebuild || kind == ActOSEnd }

// addBuild note l'image de la cible du constat, si vous la construisez.
func (x *actAcc) addBuild(f *Finding) {
	if !buildKind(x.a.Kind) || f.Kind != KindContainer || f.Origin == OriginUsed {
		return
	}
	img := NormImage(f.Image)
	if img == "" {
		img = displayTarget(f)
	}
	b := x.builds[img]
	if b == nil {
		if x.builds == nil {
			x.builds = map[string]*ActionBuild{}
		}
		b = &ActionBuild{Image: img, local: localImage(f.Kind, f.Image, f.ImageDigest)}
		x.builds[img] = b
	}
	if name := displayTarget(f); !slices.Contains(b.Targets, name) {
		b.Targets = append(b.Targets, name)
	}
	b.Folder = cmp.Or(b.Folder, f.Folder)
	if b.RepoURL == "" {
		b.setRepo(f)
	}
}

// setRepo : le dépôt d'où l'image de la cible est construite, d'après son étiquette OCI, à défaut
// d'après Coolify (la cible ou sa voisine qui construit l'image sur place).
func (b *ActionBuild) setRepo(f *Finding) {
	if u := RepoWebURL(f.ImageSource); u != "" {
		b.RepoURL, b.Repo, b.Revision, b.Labeled = u, strings.TrimPrefix(u, "https://"), f.ImageRevision, true
		return
	}
	if r := gitRepo(f); r != "" {
		if u := cmp.Or(RepoWebURL(r), RepoURL(r, "")); strings.HasPrefix(u, "https://") {
			b.RepoURL, b.Repo = u, strings.TrimPrefix(u, "https://")
		}
	}
}

// absorbBuilds ajoute au geste x les images de y (reconstructions regroupées).
func (x *actAcc) absorbBuilds(y *actAcc) {
	for img, b := range y.builds {
		have := x.builds[img]
		if have == nil {
			if x.builds == nil {
				x.builds = map[string]*ActionBuild{}
			}
			x.builds[img] = b
			continue
		}
		for _, t := range b.Targets {
			if !slices.Contains(have.Targets, t) {
				have.Targets = append(have.Targets, t)
			}
		}
		have.Folder = cmp.Or(have.Folder, b.Folder)
		if have.RepoURL == "" {
			have.Repo, have.RepoURL, have.Revision, have.Labeled = b.Repo, b.RepoURL, b.Revision, b.Labeled
		}
	}
}

// finishBuilds : les images du geste, rangées par dossier (sans dossier en dernier) puis par nom,
// chacune avec son dépôt connecté et la ligne FROM de son Dockerfile, ajoutée aux déclarations.
func (x *actAcc) finishBuilds(a *Action, idx *bumpIndex) {
	if len(x.builds) == 0 {
		return
	}
	a.Builds = make([]ActionBuild, 0, len(x.builds))
	for _, b := range x.builds {
		ab := *b
		ab.Targets = slices.Clone(b.Targets)
		slices.Sort(ab.Targets)
		if ab.RepoURL != "" {
			idx.attachRepo(a, &ab)
		}
		a.Builds = append(a.Builds, ab)
	}
	slices.SortFunc(a.Builds, func(p, q ActionBuild) int {
		return cmp.Or(boolCmp(p.Folder == "", q.Folder == ""), cmp.Compare(p.Folder, q.Folder), cmp.Compare(p.Image, q.Image))
	})
}

// attachRepo : le dépôt de l'image est-il connecté, a-t-il une ligne FROM à monter (ajoutée aux
// déclarations du geste) ; son lien rejoint ceux du geste (Coolify donne déjà le sien).
func (idx *bumpIndex) attachRepo(a *Action, b *ActionBuild) {
	key := RepoURLKey(b.RepoURL)
	b.Connected = idx.connected(key)
	if d, ok := idx.dockerfileOf(key, buildDistro(a)); ok {
		b.Dockerfile = &d
		if !slices.ContainsFunc(a.Declared, func(e ActionDecl) bool { return e.Repo == d.Repo && e.File == d.File && e.Line == d.Line }) {
			a.Declared = append(slices.Clip(a.Declared), d)
		}
	}
	if b.Labeled && !hasLink(a.Links, b.RepoURL) {
		a.Links = append(slices.Clip(a.Links), ActionLink{Label: "Dépôt " + b.Repo, URL: b.RepoURL})
	}
}

// buildDistro : la distribution de l'image de base du geste, en minuscules (« alpine »).
func buildDistro(a *Action) string {
	if a.OS != nil && a.OS.OSEnd != nil {
		return strings.ToLower(a.OS.Distro)
	}
	d, _, _ := strings.Cut(a.Ecosystem, ":")
	return strings.ToLower(d)
}

// connected : le dépôt (« hôte/chemin ») est connecté, ou en est un sous-dossier.
func (idx *bumpIndex) connected(key string) bool {
	for k := range idx.repoKeys {
		if key == k || strings.HasPrefix(key, k+"/") {
			return true
		}
	}
	return false
}

// dockerfileOf : la ligne FROM à monter d'un Dockerfile du dépôt key. Celle de la distribution du
// geste d'abord (le FROM alpine d'une construction en deux étapes, pas le golang qui compile), puis
// le Dockerfile le moins profond, puis la dernière étape.
func (idx *bumpIndex) dockerfileOf(key, distro string) (ActionDecl, bool) {
	prefix := "https://" + key + "/"
	var best *Bump
	rank := func(b *Bump) (bool, int, int) {
		return lastSegment(NormImage(b.Name)) == distro, strings.Count(b.File, "/"), b.Line
	}
	for i := range idx.dockerfiles {
		b := &idx.dockerfiles[i]
		if !strings.HasPrefix(strings.ToLower(b.Link), prefix) {
			continue
		}
		if best == nil {
			best = b
			continue
		}
		m, depth, line := rank(b)
		bm, bdepth, bline := rank(best)
		if cmp.Or(boolCmp(bm, m), cmp.Compare(depth, bdepth), cmp.Compare(bline, line)) < 0 {
			best = b
		}
	}
	if best == nil {
		return ActionDecl{}, false
	}
	return idx.declOf(*best), true
}

func lastSegment(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

// dockerfileName : un fichier de construction d'image (Dockerfile, Containerfile, api.dockerfile).
func dockerfileName(file string) bool {
	b := strings.ToLower(path.Base(file))
	return strings.HasPrefix(b, "dockerfile") || strings.HasPrefix(b, "containerfile") || strings.HasSuffix(b, ".dockerfile")
}

// buildSteps : d'où les images du geste sont construites, et qui les porte. Sur plusieurs
// dossiers, une ligne par dossier : chaque équipe y lit les siennes. Les images sans dépôt connu
// tiennent en une ligne, qui propose d'ajouter l'étiquette au build ; les dépôts qui ne sont pas
// connectés, en une autre.
func buildSteps(a *Action) []string {
	if len(a.Builds) == 0 {
		return nil
	}
	var out []string
	if folders := buildFolders(a.Builds); len(folders) > 1 {
		for _, f := range folders {
			out = append(out, folderBuildStep(a.Builds, f))
		}
	} else if s := sourcesStep(a.Builds, folders[0]); s != "" {
		out = append(out, s)
	}
	var bare, apart []string
	for i := range a.Builds {
		b := &a.Builds[i]
		switch {
		case b.Repo == "" && !b.local:
			bare = append(bare, b.Image)
		case b.Labeled && !b.Connected && !slices.Contains(apart, b.Repo):
			apart = append(apart, b.Repo)
		}
	}
	if len(bare) > 0 {
		out = append(out, "Sans étiquette de source : "+strings.Join(bare, ", ")+". Argonis ne sait pas d'où "+pluralFr(len(bare), "elle est construite", "elles sont construites")+
			` : ajouter au build LABEL org.opencontainers.image.source="https://<forge>/<dépôt>" (dans le Dockerfile, ou docker build --label ; docker/build-push-action la pose déjà), et le geste nommera le dépôt.`)
	}
	if len(apart) > 0 {
		out = append(out, pluralFr(len(apart), "Dépôt non connecté à Argonis : ", "Dépôts non connectés à Argonis : ")+strings.Join(apart, ", ")+
			". Le connecter (Réglages, dépôts) pour qu'Argonis montre la ligne FROM de son Dockerfile et propose la PR qui la monte.")
	}
	return out
}

// buildFolders : les dossiers des images, dans l'ordre de a.Builds ("" : sans dossier).
func buildFolders(bs []ActionBuild) []string {
	var out []string
	for i := range bs {
		if !slices.Contains(out, bs[i].Folder) {
			out = append(out, bs[i].Folder)
		}
	}
	return out
}

// folderBuildStep : la ligne d'un dossier, « Dossier paiement, à reconstruire par l'équipe qui le
// porte : api depuis forge.exemple.fr/paiement/api ; worker (dépôt inconnu). » par exemple.
func folderBuildStep(bs []ActionBuild, folder string) string {
	var items []string
	for i := range bs {
		if b := &bs[i]; b.Folder == folder {
			items = append(items, buildItem(b))
		}
	}
	head := "Dossier " + folder + ", à reconstruire par l'équipe qui le porte : "
	if folder == "" {
		head = "Sans dossier : "
	}
	return head + strings.Join(items, " ; ") + "."
}

// sourcesStep : un seul dossier (ou aucun) : d'où chaque image est construite. "" : aucune
// étiquette de source (la ligne des images sans étiquette le dit).
func sourcesStep(bs []ActionBuild, folder string) string {
	var items []string
	labeled := false
	for i := range bs {
		if b := &bs[i]; b.Repo != "" {
			items = append(items, buildItem(b))
			labeled = labeled || b.Labeled
		}
	}
	if !labeled { // le dépôt de Coolify est déjà dans le titre et les liens du geste
		return ""
	}
	s := "D'où " + pluralFr(len(items), "l'image est construite : ", "les images sont construites : ") + strings.Join(items, " ; ")
	if folder != "" {
		s += " (dossier " + folder + ")"
	}
	return s + "."
}

// buildItem : « api depuis forge.exemple.fr/paiement/api (commit 1a2b3c4) », ou « worker (dépôt
// inconnu) » sans source.
func buildItem(b *ActionBuild) string {
	if b.Repo == "" {
		return b.Image + " (dépôt inconnu)"
	}
	s := b.Image + " depuis " + b.Repo
	if r := b.ShortRevision(); r != "" {
		s += " (commit " + r + ")"
	}
	if !b.Labeled {
		s += " (dépôt de Coolify)"
	}
	return s
}

// RebuildBy : pour une alerte ou un rapport, « à reconstruire par vous : dépôt X » (dépôts X, Y),
// "" quand aucune image du geste ne nomme son dépôt par son étiquette OCI (celui de Coolify est
// déjà dans le titre du geste).
func (a *Action) RebuildBy() string {
	var repos []string
	for i := range a.Builds {
		if b := &a.Builds[i]; b.Labeled && !slices.Contains(repos, b.Repo) {
			repos = append(repos, b.Repo)
		}
	}
	switch len(repos) {
	case 0:
		return ""
	case 1:
		return "à reconstruire par vous : dépôt " + repos[0]
	case 2, 3:
		return "à reconstruire par vous : dépôts " + strings.Join(repos, ", ")
	}
	return "à reconstruire par vous : dépôts " + strings.Join(repos[:2], ", ") + " et " + strconv.Itoa(len(repos)-2) + pluralFr(len(repos)-2, " autre", " autres")
}
