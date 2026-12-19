package bump

import (
	"bytes"
	"cmp"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// skipDirs ne sont jamais parcourus.
var skipDirs = map[string]bool{".git": true, "node_modules": true, ".terraform": true, "vendor": true, ".terragrunt-cache": true, "target": true}

const maxFile = 2 << 20

// ScanDir repère les composants versionnés d'un dépôt d'infrastructure. Le dépôt est lu
// à travers os.Root : un lien symbolique ne peut pas faire sortir la lecture du dépôt.
func ScanDir(root, repo string) ([]Dep, error) {
	rt, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rt.Close() }() // lecture seule
	sc := &scan{root: rt, repo: repo, helmRepos: map[string]string{}}
	err = fs.WalkDir(rt.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return fs.SkipDir // dossier illisible : on le saute
		case d.IsDir() && skipDirs[d.Name()] && rel != ".":
			return filepath.SkipDir
		case !d.IsDir():
			sc.file(rel, d)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, p := range sc.pending {
		if u, ok := sc.helmRepos[p.srcName]; ok {
			p.d.Registry = u
			sc.deps = append(sc.deps, p.d)
		}
	}
	return sc.deps, nil
}

// pendingHelm attend l'URL de son HelmRepository, qui peut être dans un autre fichier.
type pendingHelm struct {
	d       Dep
	srcName string
}

// scan accumule ce que ScanDir trouve dans un dépôt.
type scan struct {
	root      *os.Root
	repo      string
	deps      []Dep
	helmRepos map[string]string // nom du HelmRepository → URL
	pending   []pendingHelm
}

// file lit un fichier du dépôt s'il est d'un type connu (rel : chemin relatif, en « / »).
func (sc *scan) file(rel string, d fs.DirEntry) {
	info, err := d.Info()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
		return
	}
	lower := strings.ToLower(d.Name())
	var parse func(rel, lower string, b []byte)
	switch ext := filepath.Ext(lower); {
	case ext == ".yaml" || ext == ".yml":
		parse = sc.yamlFile
	case ext == ".tf":
		parse = func(rel, _ string, b []byte) { sc.add(rel, extractTerraform(b)) }
	case lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile") || lower == "containerfile":
		parse = func(rel, _ string, b []byte) { sc.add(rel, extractDockerfile(b)) }
	default:
		return
	}
	b, err := sc.root.ReadFile(filepath.FromSlash(rel))
	if err != nil {
		return
	}
	parse(rel, lower, b)
}

func (sc *scan) yamlFile(rel, lower string, b []byte) {
	if strings.Contains(rel, ".github/workflows/") {
		sc.add(rel, extractActions(b))
	}
	if lower == "requirements.yml" || lower == "requirements.yaml" || bytes.Contains(b, []byte("collections:")) || bytes.Contains(b, []byte("roles:")) {
		sc.add(rel, extractAnsible(b))
	}
	y := extractYAML(b)
	for url, n := range y.helmRepos {
		sc.helmRepos[n] = url
	}
	sc.add(rel, y.deps)
	for _, h := range y.helm {
		h.d.File, h.d.Repo = rel, sc.repo
		sc.pending = append(sc.pending, h)
	}
}

// add range des composants trouvés dans rel.
func (sc *scan) add(rel string, found []Dep) {
	for _, f := range found {
		f.File, f.Repo = rel, sc.repo
		sc.deps = append(sc.deps, f)
	}
}

type yamlResult struct {
	deps      []Dep
	helm      []pendingHelm
	helmRepos map[string]string // URL → nom (inversé plus haut)
}

// extractYAML parcourt tous les documents d'un fichier YAML (manifestes Kubernetes,
// Flux, Kustomize, docker-compose).
func extractYAML(b []byte) yamlResult {
	res := yamlResult{helmRepos: map[string]string{}}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var doc yaml.Node
		if dec.Decode(&doc) != nil {
			break // fin du fichier, ou fichier non YAML (gabarit Helm…) : on garde ce qui a été lu
		}
		if len(doc.Content) > 0 {
			res.document(doc.Content[0])
		}
	}
	return res
}

// document lit un document YAML ; ses composants portent le nom et l'espace de noms de
// la ressource qui les déclare.
func (res *yamlResult) document(root *yaml.Node) {
	owner := scalar(mapGet(mapGet(root, "metadata"), "name"))
	ns := scalar(mapGet(mapGet(root, "metadata"), "namespace"))
	first, firstHelm := len(res.deps), len(res.helm)
	switch scalar(mapGet(root, "kind")) {
	case "HelmRepository":
		if u := scalar(mapGet(mapGet(root, "spec"), "url")); u != "" && owner != "" {
			res.helmRepos[strings.TrimRight(u, "/")] = owner
		}
	case "HelmRelease":
		res.helmRelease(root)
	case "OCIRepository":
		spec := mapGet(root, "spec")
		url := strings.TrimPrefix(scalar(mapGet(spec, "url")), "oci://")
		tag := mapGet(mapGet(spec, "ref"), "tag")
		if tag != nil && url != "" && isExact(scalar(tag)) {
			res.deps = append(res.deps, Dep{Kind: KindImage, Name: url, Current: scalar(tag), Line: tag.Line})
		}
	}
	res.kustomizeImages(mapGet(root, "images"))
	// Tout champ « image: » (Deployment, StatefulSet, CronJob, docker-compose…).
	walk(root, func(key string, v *yaml.Node) {
		if key != "image" || v.Kind != yaml.ScalarNode {
			return
		}
		if name, tag, ok := splitImage(v.Value); ok {
			res.deps = append(res.deps, Dep{Kind: KindImage, Name: name, Current: tag, Line: v.Line})
		}
	})
	for i := first; i < len(res.deps); i++ {
		res.deps[i].Owner, res.deps[i].Namespace = owner, ns
	}
	for i := firstHelm; i < len(res.helm); i++ {
		res.helm[i].d.Owner, res.helm[i].d.Namespace = owner, ns
	}
}

// helmRelease lit le chart d'une HelmRelease (Flux) et les images écrites dans ses values.
func (res *yamlResult) helmRelease(root *yaml.Node) {
	cs := mapGet(mapGet(mapGet(root, "spec"), "chart"), "spec")
	ver := mapGet(cs, "version")
	chart := scalar(mapGet(cs, "chart"))
	src := scalar(mapGet(mapGet(cs, "sourceRef"), "name"))
	if ver != nil && chart != "" && isExact(scalar(ver)) {
		res.helm = append(res.helm, pendingHelm{Dep{Kind: KindHelm, Name: chart, Current: scalar(ver), Line: ver.Line}, src})
	}
	if vals := mapGet(mapGet(root, "spec"), "values"); vals != nil {
		walk(vals, func(key string, v *yaml.Node) {
			if d, ok := valuesImage(key, v); ok {
				res.deps = append(res.deps, d)
			}
		})
	}
}

// valuesImage reconnaît une image écrite dans des values : image: {registry, repository, tag}
// (Infisical, Bitnami…).
func valuesImage(key string, v *yaml.Node) (Dep, bool) {
	if !strings.HasSuffix(strings.ToLower(key), "image") || v.Kind != yaml.MappingNode {
		return Dep{}, false
	}
	repo := scalar(mapGet(v, "repository"))
	t := mapGet(v, "tag")
	if repo == "" || t == nil || t.Kind != yaml.ScalarNode {
		return Dep{}, false
	}
	cur := strings.TrimSpace(t.Value)
	if cur == "" || cur == tagLatest || strings.ContainsAny(cur, "${}") {
		return Dep{}, false
	}
	if reg := scalar(mapGet(v, "registry")); reg != "" {
		repo = strings.TrimRight(reg, "/") + "/" + repo
	}
	return Dep{Kind: KindImage, Name: repo, Current: cur, Line: t.Line}, true
}

// kustomizeImages lit images: [{name, newName, newTag}] de Kustomize.
func (res *yamlResult) kustomizeImages(imgs *yaml.Node) {
	if imgs == nil || imgs.Kind != yaml.SequenceNode {
		return
	}
	for _, it := range imgs.Content {
		tag := mapGet(it, "newTag")
		n := cmp.Or(scalar(mapGet(it, "newName")), scalar(mapGet(it, "name")))
		if tag != nil && n != "" && scalar(tag) != "" {
			res.deps = append(res.deps, Dep{Kind: KindImage, Name: n, Current: scalar(tag), Line: tag.Line})
		}
	}
}

func walk(n *yaml.Node, f func(key string, v *yaml.Node)) {
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			f(n.Content[i].Value, n.Content[i+1])
			walk(n.Content[i+1], f)
		}
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, c := range n.Content {
			walk(c, f)
		}
	case yaml.ScalarNode, yaml.AliasNode: // feuilles : rien dessous
	}
}

func mapGet(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func scalar(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// isExact : une version fixe (pas une plage « 1.x », « >=1.0 », « * »).
func isExact(v string) bool {
	_, ok := ParseVersion(v)
	return ok
}

// splitImage découpe « registre/nom:tag ». ok est faux pour les références avec
// condensat seul, les variables (${…}, {{…}}) ou sans tag.
func splitImage(ref string) (name, tag string, ok bool) {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.ContainsAny(ref, "${}") {
		return "", "", false
	}
	if i := strings.Index(ref, "@sha256:"); i >= 0 {
		// tag@sha256:… : on suit le tag, la réécriture garde la ligne cohérente seulement
		// si le condensat est absent ; on l'ignore pour ne pas casser l'épinglage.
		return "", "", false
	}
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon <= slash {
		return ref, tagLatest, true // sans tag : équivaut à latest
	}
	return ref[:colon], ref[colon+1:], true
}

var (
	tfSource  = regexp.MustCompile(`^\s*source\s*=\s*"([^"]+)"`)
	tfVersion = regexp.MustCompile(`^\s*version\s*=\s*"\s*(~>|>=|<=|=|>|<)?\s*([^",\s]+)`)
	tfModule  = regexp.MustCompile(`^\s*module\s+"[^"]+"\s*{`)
	tfReqProv = regexp.MustCompile(`^\s*required_providers\s*{`)
	tfProvDef = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=\s*{`)
)

// extractTerraform lit les providers (required_providers) et les modules du registre.
// Analyse volontairement légère : un bloc à la fois, ligne par ligne.
func extractTerraform(b []byte) []Dep {
	t := tfScanner{provDepth: -1}
	for i, ln := range strings.Split(string(b), "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		t.enter(ln)
		t.collect(i+1, ln)
		t.leave(ln)
	}
	return t.deps
}

// tfScanner suit les blocs module, required_providers et leurs fournisseurs, ligne à ligne.
type tfScanner struct {
	depth, provDepth int
	mode             string // "", blockModule, blockProviders ou blockProvider
	src              string // source du bloc en cours
	deps             []Dep
}

// enter repère l'ouverture d'un bloc intéressant.
func (t *tfScanner) enter(ln string) {
	switch {
	case tfModule.MatchString(ln):
		t.mode, t.provDepth, t.src = blockModule, t.depth+1, ""
	case tfReqProv.MatchString(ln):
		t.mode, t.provDepth = blockProviders, t.depth+1
	case t.mode == blockProviders && t.depth == t.provDepth && tfProvDef.MatchString(ln):
		t.mode, t.provDepth, t.src = blockProvider, t.depth+1, ""
	}
}

// collect lit source et version dans un bloc module ou fournisseur.
func (t *tfScanner) collect(line int, ln string) {
	if t.mode != blockModule && t.mode != blockProvider {
		return
	}
	if m := tfSource.FindStringSubmatch(ln); m != nil {
		t.src = m[1]
	}
	m := tfVersion.FindStringSubmatch(ln)
	if m == nil || t.src == "" {
		return
	}
	kind := KindProvider
	if t.mode == blockModule {
		kind = KindModule
	}
	if isRegistrySource(t.src, kind) && isExact(m[2]) {
		t.deps = append(t.deps, Dep{Kind: kind, Name: t.src, Current: m[2], Constraint: m[1], Line: line})
	}
}

// leave suit la profondeur des accolades et referme les blocs quittés.
func (t *tfScanner) leave(ln string) {
	t.depth += strings.Count(ln, "{") - strings.Count(ln, "}")
	if t.depth >= t.provDepth {
		return
	}
	switch t.mode {
	case blockProvider:
		t.mode, t.provDepth, t.src = blockProviders, t.provDepth-1, ""
	case blockModule:
		t.mode, t.provDepth, t.src = "", -1, ""
	case blockProviders:
		t.mode, t.provDepth = "", -1
	}
}

// isRegistrySource écarte les sources git, locales et http.
func isRegistrySource(src, kind string) bool {
	if strings.HasPrefix(src, ".") || strings.HasPrefix(src, "/") || strings.Contains(src, "::") || strings.HasPrefix(src, "git@") ||
		strings.HasPrefix(src, "http") || strings.HasPrefix(src, "github.com") {
		return false
	}
	n := strings.Count(src, "/")
	if kind == KindProvider {
		return n == 1 || n == 2
	}
	return n == 2 || n == 3
}

var dockerFrom = regexp.MustCompile(`(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)`)

func extractDockerfile(b []byte) []Dep {
	var deps []Dep
	for i, ln := range strings.Split(string(b), "\n") {
		m := dockerFrom.FindStringSubmatch(ln)
		if len(m) < 2 || strings.EqualFold(m[1], "scratch") {
			continue
		}
		if name, tag, ok := splitImage(m[1]); ok {
			deps = append(deps, Dep{Kind: KindImage, Name: name, Current: tag, Line: i + 1})
		}
	}
	return deps
}

var actionUses = regexp.MustCompile(`^\s*-?\s*uses:\s*([A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)(?:/[^@\s]+)?@(v?\d+(?:\.\d+){0,2})\s*(?:#.*)?$`)

func extractActions(b []byte) []Dep {
	var deps []Dep
	for i, ln := range strings.Split(string(b), "\n") {
		if m := actionUses.FindStringSubmatch(ln); m != nil {
			deps = append(deps, Dep{Kind: KindAction, Name: m[1], Current: m[2], Line: i + 1})
		}
	}
	return deps
}

// extractAnsible lit un requirements.yml (collections et rôles).
func extractAnsible(b []byte) []Dep {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	var deps []Dep
	for _, sec := range []struct{ key, kind string }{{"collections", KindCollection}, {"roles", KindRole}} {
		list := mapGet(root, sec.key)
		if list == nil || list.Kind != yaml.SequenceNode {
			continue
		}
		for _, it := range list.Content {
			ver := mapGet(it, "version")
			name := scalar(mapGet(it, "name"))
			if name == "" {
				name = scalar(mapGet(it, "src"))
			}
			if ver == nil || name == "" || !isExact(scalar(ver)) || strings.Contains(name, "://") {
				continue
			}
			deps = append(deps, Dep{Kind: sec.kind, Name: name, Current: scalar(ver), Line: ver.Line})
		}
	}
	return deps
}

// Littéraux du paquet, nommés une fois.
const (
	tagLatest      = "latest"    // tag flottant : aucune version précise
	blockModule    = "module"    // bloc module de Terraform
	blockProvider  = "provider"  // bloc provider de Terraform
	blockProviders = "providers" // bloc required_providers, et catégorie du registre Terraform
)
