package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// Rôle d'un paquet applicatif dans son projet : c'est ce qui dit si vous pouvez agir
// dessus vous-même.
const (
	DepDirect   = "direct"   // déclaré dans le manifeste du projet : vous le mettez à jour
	DepIndirect = "indirect" // tiré par une autre dépendance : il suit la mise à jour de celle-ci
	DepSystem   = "system"   // fourni par l'image ou le système (npm global, Python du système)
)

// maxManifest borne la lecture d'un manifeste ou d'un lockfile.
const maxManifest = 32 << 20

// annotateDeps renseigne Dep et Via des paquets applicatifs : la racine du projet est le
// dossier du lockfile (ou celui qui contient node_modules), son manifeste dit ce qui est
// direct, et son lockfile, quand il le permet, par quelle dépendance directe arrive
// chaque dépendance indirecte. Sans manifeste lisible, Dep reste vide (inconnu).
func annotateDeps(pkgs []Package, open opener) {
	projects := map[string]*project{}
	for i := range pkgs {
		p := &pkgs[i]
		eco := p.Ecosystem
		if p.Location == "" || IsOSEcosystem(eco) {
			continue
		}
		if declaredIn(eco, p.Location) {
			p.Dep = DepDirect // le paquet vient du manifeste lui-même
			continue
		}
		root := projectRoot(eco, p.Location)
		if systemRoot(eco, root, p.Location) {
			p.Dep = DepSystem
			continue
		}
		key := eco + "\x00" + root
		pr, ok := projects[key]
		if !ok {
			pr = loadProject(eco, root, p.Location, open)
			projects[key] = pr
		}
		if pr != nil {
			pr.classify(p)
		}
	}
}

type project struct {
	eco      string
	known    bool            // le manifeste a été lu : ce qui n'y est pas est indirect
	direct   map[string]bool // noms normalisés
	indirect map[string]bool // déclarés indirects (go.mod)
	via      map[string][]string
	// devOnly : paquets que le graphe du lockfile n'atteint que depuis les devDependencies ;
	// path : par où chaque paquet arrive (voir reachFrom).
	devOnly map[string]bool
	path    map[string]string
}

// classify dit si le paquet est direct ou indirect dans ce projet, et par où il arrive.
func (pr *project) classify(p *Package) {
	name := normName(p.Ecosystem, p.Name)
	switch {
	case pr.direct[name]:
		p.Dep = DepDirect
	case pr.indirect[name] || pr.known:
		p.Dep = DepIndirect
		p.Via = pr.via[name]
		if len(p.Via) == 0 {
			p.Via = nestedParent(p.Location, pr.direct)
		}
		p.Path = pr.path[name]
	}
	// Le groupe « dev » du lockfile n'est posé que sur l'exemplaire qu'il décrit : la copie
	// installée sous node_modules (que l'inventaire lit aussi) ne l'a pas. Le graphe le dit pour
	// toutes.
	if pr.devOnly[name] {
		p.DevOnly = true
	}
}

// declaredIn : manifestes dont chaque entrée est une dépendance déclarée par le projet.
func declaredIn(eco, loc string) bool {
	b := path.Base(loc)
	switch eco {
	case "Maven":
		return b == "pom.xml" || strings.HasSuffix(b, ".gradle") || strings.HasSuffix(b, ".gradle.kts")
	case ecoPyPI:
		return strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt")
	}
	return false
}

// IsOSEcosystem indique un écosystème de paquets système (Debian:12, Alpine:v3.20…),
// par opposition aux dépendances d'application (npm, PyPI, Go…).
func IsOSEcosystem(eco string) bool {
	base, _, _ := strings.Cut(eco, ":")
	switch base {
	case "Debian", "Ubuntu", "Alpine", "Red Hat", "Rocky Linux", "AlmaLinux", "SUSE", "openSUSE", "Photon OS",
		"Wolfi", "Chainguard", "Mageia", "openEuler", "Azure Linux", "CBL-Mariner", "Amazon Linux", "Oracle Linux",
		"Arch Linux", "MinimOS", "Echo", "Fedora", "CentOS", "Linux":
		return true
	}
	return false
}

// projectRoot donne le dossier du projet auquel appartient un emplacement.
func projectRoot(eco, loc string) string {
	loc = strings.TrimPrefix(loc, "/")
	if eco == ecoNpm {
		if i := strings.Index(loc, "node_modules/"); i >= 0 {
			return strings.TrimSuffix(loc[:i], "/")
		}
	}
	return path.Dir(loc)
}

// systemRoot repère les paquets livrés avec l'environnement d'exécution plutôt qu'avec
// votre application : npm et ses modules globaux, Python du système, gems du système.
func systemRoot(eco, root, loc string) bool {
	loc = strings.TrimPrefix(loc, "/")
	switch eco {
	case ecoNpm:
		for _, p := range []string{"usr/local/lib", "usr/lib", "opt/yarn", "usr/local/share/.config/yarn/global", "root/.npm", "usr/local/share/npm"} {
			if root == p || strings.HasPrefix(loc, p+"/node_modules/") {
				return true
			}
		}
	case ecoPyPI:
		return strings.HasPrefix(loc, "usr/lib/python") || strings.HasPrefix(loc, "usr/share/python")
	case "RubyGems":
		return strings.HasPrefix(loc, "usr/lib/ruby") || strings.HasPrefix(loc, "usr/share/rubygems")
	}
	return false
}

func normName(eco, n string) string {
	switch eco {
	case ecoPyPI:
		return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(n))
	case "Packagist", "NuGet":
		return strings.ToLower(n)
	}
	return n
}

func readFile(open opener, p string) []byte {
	ra, closeFn, err := open(p)
	if err != nil {
		return nil
	}
	defer closeFn()
	b, err := io.ReadAll(io.NewSectionReader(ra, 0, maxManifest+1))
	if err != nil || len(b) > maxManifest {
		return nil
	}
	return b
}

func join(root, name string) string {
	if root == "" || root == "." {
		return name
	}
	return root + "/" + name
}

func loadProject(eco, root, loc string, open opener) *project {
	pr := &project{eco: eco, direct: map[string]bool{}, indirect: map[string]bool{}, via: map[string][]string{}}
	switch eco {
	case ecoNpm:
		pr.loadNpm(root, open)
	case ecoPyPI:
		pr.loadPython(root, open)
	case "Go":
		pr.loadGo(loc, open)
	case "Packagist":
		pr.loadComposer(root, open)
	case "crates.io":
		if b := readFile(open, join(root, "Cargo.toml")); b != nil {
			pr.add(tomlKeys(b, "dependencies", "dev-dependencies", "build-dependencies")...)
			pr.known = true
		}
	case "RubyGems":
		if b := readFile(open, join(root, "Gemfile")); b != nil {
			pr.add(gemfileNames(b)...)
			pr.known = true
		}
	}
	if !pr.known {
		return nil
	}
	return pr
}

// add note des dépendances directes, sous leur nom normalisé.
func (pr *project) add(names ...string) {
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			pr.direct[normName(pr.eco, n)] = true
			pr.known = true
		}
	}
}

// loadNpm lit package.json, puis le lockfile disponible pour savoir par où arrive chaque
// dépendance indirecte.
func (pr *project) loadNpm(root string, open opener) {
	var m struct {
		Dependencies         map[string]any `json:"dependencies"`
		DevDependencies      map[string]any `json:"devDependencies"`
		OptionalDependencies map[string]any `json:"optionalDependencies"`
		PeerDependencies     map[string]any `json:"peerDependencies"`
	}
	if b := readFile(open, join(root, "package.json")); b == nil || json.Unmarshal(b, &m) != nil {
		return
	}
	pr.known = true
	prod := map[string]bool{}
	for _, d := range []map[string]any{m.Dependencies, m.OptionalDependencies, m.PeerDependencies} {
		for n := range d {
			pr.direct[n], prod[n] = true, true
		}
	}
	var dev []string
	for n := range m.DevDependencies {
		pr.direct[n] = true
		if !prod[n] {
			dev = append(dev, n)
		}
	}
	var graph map[string][]string
	if b := readFile(open, join(root, "package-lock.json")); b != nil {
		graph = npmLockGraph(b)
	} else if b := readFile(open, join(root, "npm-shrinkwrap.json")); b != nil {
		graph = npmLockGraph(b)
	} else if b := readFile(open, join(root, "pnpm-lock.yaml")); b != nil {
		graph = pnpmLockGraph(b)
	} else if b := readFile(open, join(root, "yarn.lock")); b != nil {
		graph = yarnLockGraph(b)
	}
	pr.via = viaFrom(graph, pr.direct)
	if graph != nil {
		pr.path, pr.devOnly = reachFrom(graph, slices.Sorted(maps.Keys(prod)), dev)
	}
}

// reachFrom parcourt le graphe en largeur depuis les dépendances d'exécution, puis depuis
// les devDependencies : pour chaque paquet atteint, le plus court chemin (« a > b > c »), et
// devOnly pour ceux que seules les devDependencies atteignent. Les noms valent pour toutes
// les versions : un paquet qu'une dépendance d'exécution tire, en quelque version que ce
// soit, n'est jamais dit de développement.
func reachFrom(g map[string][]string, prod, dev []string) (map[string]string, map[string]bool) {
	slices.Sort(dev)
	paths := map[string]string{}
	bfs := func(roots []string) []string {
		var reached []string
		queue := make([]string, 0, len(roots))
		for _, r := range roots {
			if _, ok := paths[r]; !ok {
				paths[r] = r
				queue = append(queue, r)
				reached = append(reached, r)
			}
		}
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			for _, c := range g[n] {
				if _, ok := paths[c]; !ok {
					paths[c] = paths[n] + " > " + c
					queue = append(queue, c)
					reached = append(reached, c)
				}
			}
		}
		return reached
	}
	bfs(prod)
	devOnly := map[string]bool{}
	for _, n := range bfs(dev) {
		devOnly[n] = true
	}
	return paths, devOnly
}

// yarnLockGraph lit yarn.lock : format 1 (yarn classique) ou YAML (Berry, yarn 2 et
// suivants) : nom → noms de ses dépendances.
func yarnLockGraph(b []byte) map[string][]string {
	if bytes.Contains(b, []byte("__metadata:")) {
		return yarnBerryGraph(b)
	}
	g := map[string][]string{}
	name, inDeps := "", false
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case !strings.HasPrefix(l, " "): // « "vite@^5.0.0", vite@^5.1.0: »
			name, inDeps = yarnName(strings.TrimSuffix(l, ":")), false
		case strings.HasPrefix(l, "    ") && inDeps: // «     esbuild "^0.21.3" »
			if f := strings.Fields(l); len(f) > 0 && name != "" {
				g[name] = append(g[name], strings.Trim(f[0], `"`))
			}
		default: // «   dependencies: », «   version "5.4.21" »
			t := strings.TrimSpace(l)
			inDeps = t == "dependencies:" || t == "optionalDependencies:"
		}
	}
	return g
}

// yarnBerryGraph lit le yarn.lock YAML de yarn 2 et suivants.
func yarnBerryGraph(b []byte) map[string][]string {
	var lock map[string]struct {
		Dependencies         map[string]string `yaml:"dependencies"`
		OptionalDependencies map[string]string `yaml:"optionalDependencies"`
		PeerDependencies     map[string]string `yaml:"peerDependencies"`
	}
	if yaml.Unmarshal(b, &lock) != nil {
		return nil
	}
	g := map[string][]string{}
	for k, p := range lock {
		if k == "__metadata" {
			continue
		}
		name := yarnName(k)
		for _, d := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for n := range d {
				g[name] = append(g[name], n)
			}
		}
	}
	return g
}

// yarnName : « "@scope/a@^1.0.0", "@scope/a@npm:^1.2" » → @scope/a.
func yarnName(k string) string {
	k, _, _ = strings.Cut(k, ",")
	k = strings.Trim(strings.TrimSpace(k), `"`)
	if i := strings.LastIndexByte(k, '@'); i > 0 {
		k = k[:i]
	}
	return k
}

// loadPython lit pyproject.toml et Pipfile, à défaut les fichiers requirements.
func (pr *project) loadPython(root string, open opener) {
	if b := readFile(open, join(root, "pyproject.toml")); b != nil {
		pr.add(pyprojectNames(b)...)
	}
	if b := readFile(open, join(root, "Pipfile")); b != nil {
		pr.add(tomlKeys(b, "packages", "dev-packages")...)
	}
	if !pr.known {
		for _, r := range []string{"requirements.txt", "requirements/base.txt", "requirements/prod.txt"} {
			pr.add(requirementNames(readFile(open, join(root, r)))...)
		}
	}
}

// loadGo lit le go.mod lui-même ; un binaire n'en a pas.
func (pr *project) loadGo(loc string, open opener) {
	if path.Base(strings.TrimPrefix(loc, "/")) != "go.mod" {
		return
	}
	b := readFile(open, loc)
	if b == nil {
		return
	}
	for _, l := range goRequires(b) {
		if l.indirect {
			pr.indirect[l.name] = true
		} else {
			pr.direct[l.name] = true
		}
	}
	pr.known = true
}

// loadComposer lit composer.json.
func (pr *project) loadComposer(root string, open opener) {
	var m struct {
		Require    map[string]any `json:"require"`
		RequireDev map[string]any `json:"require-dev"`
	}
	if b := readFile(open, join(root, "composer.json")); b == nil || json.Unmarshal(b, &m) != nil {
		return
	}
	pr.known = true
	for _, d := range []map[string]any{m.Require, m.RequireDev} {
		for n := range d {
			pr.direct[strings.ToLower(n)] = true
		}
	}
}

// npmLockGraph lit package-lock.json (v2, v3) : nom → noms de ses dépendances.
func npmLockGraph(b []byte) map[string][]string {
	var lock struct {
		Packages map[string]struct {
			Dependencies         map[string]string `json:"dependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			PeerDependencies     map[string]string `json:"peerDependencies"`
		} `json:"packages"`
		Dependencies map[string]npmV1 `json:"dependencies"` // v1
	}
	if json.Unmarshal(b, &lock) != nil {
		return nil
	}
	g := map[string][]string{}
	for k, p := range lock.Packages {
		if k == "" {
			continue
		}
		name := k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
		for _, d := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for n := range d {
				g[name] = append(g[name], n)
			}
		}
	}
	var walk func(map[string]npmV1)
	walk = func(m map[string]npmV1) {
		for n, d := range m {
			for r := range d.Requires {
				g[n] = append(g[n], r)
			}
			walk(d.Dependencies)
		}
	}
	walk(lock.Dependencies)
	return g
}

type npmV1 struct {
	Requires     map[string]string `json:"requires"`
	Dependencies map[string]npmV1  `json:"dependencies"`
}

// pnpmLockGraph lit pnpm-lock.yaml (v6 à v9) : nom → noms de ses dépendances.
func pnpmLockGraph(b []byte) map[string][]string {
	var lock struct {
		Packages  map[string]pnpmPkg `yaml:"packages"`
		Snapshots map[string]pnpmPkg `yaml:"snapshots"`
	}
	if yaml.Unmarshal(b, &lock) != nil {
		return nil
	}
	g := map[string][]string{}
	for _, m := range []map[string]pnpmPkg{lock.Packages, lock.Snapshots} {
		for k, p := range m {
			name := pnpmName(k)
			for _, d := range []map[string]string{p.Dependencies, p.OptionalDependencies} {
				for n := range d {
					g[name] = append(g[name], n)
				}
			}
		}
	}
	return g
}

type pnpmPkg struct {
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

// pnpmName : « /@scope/nom@1.2.3(peer@1) », « nom@1.2.3 » → nom.
func pnpmName(k string) string {
	k = strings.TrimPrefix(k, "/")
	if i := strings.IndexByte(k, '('); i >= 0 {
		k = k[:i]
	}
	if i := strings.LastIndexByte(k, '@'); i > 0 {
		k = k[:i]
	}
	if i := strings.IndexByte(k, '/'); i > 0 && !strings.HasPrefix(k, "@") {
		k = k[:i] // ancien format « nom/1.2.3 »
	}
	return k
}

// viaFrom parcourt le graphe depuis chaque dépendance directe : pour chaque paquet
// atteint, les dépendances directes qui le tirent (au plus 5, triées).
func viaFrom(g map[string][]string, direct map[string]bool) map[string][]string {
	out := map[string][]string{}
	if g == nil {
		return out
	}
	roots := make([]string, 0, len(direct))
	for d := range direct {
		roots = append(roots, d)
	}
	slices.Sort(roots)
	for _, d := range roots {
		for _, c := range reachable(g, d) {
			if !direct[c] && len(out[c]) < 5 {
				out[c] = append(out[c], d)
			}
		}
	}
	return out
}

// reachable liste, en largeur d'abord, les paquets qu'amène from (lui exclu).
func reachable(g map[string][]string, from string) []string {
	var out []string
	seen := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, c := range g[n] {
			if !seen[c] {
				seen[c] = true
				queue = append(queue, c)
				out = append(out, c)
			}
		}
	}
	return out
}

// nestedParent : « app/node_modules/a/node_modules/b/package.json » → b vient de a.
func nestedParent(loc string, direct map[string]bool) []string {
	parts := strings.Split(loc, "node_modules/")
	if len(parts) < 3 {
		return nil
	}
	seg := strings.Split(parts[1], "/")
	n := seg[0]
	if strings.HasPrefix(n, "@") && len(seg) > 1 {
		n += "/" + seg[1]
	}
	if n == ".pnpm" || !direct[n] {
		return nil
	}
	return []string{n}
}

var reqName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

func requirementNames(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := sc.Text()
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = l[:i]
		}
		if strings.HasPrefix(strings.TrimSpace(l), "-") {
			continue
		}
		if m := reqName.FindStringSubmatch(l); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

func pyprojectNames(b []byte) []string {
	var m struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Dependencies    map[string]any `toml:"dependencies"`
				DevDependencies map[string]any `toml:"dev-dependencies"`
				Group           map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
		DependencyGroups map[string][]any `toml:"dependency-groups"`
	}
	if _, err := toml.Decode(string(b), &m); err != nil {
		return nil
	}
	var out []string
	for _, s := range pep621Specs(m.Project.Dependencies, m.Project.OptionalDependencies, m.DependencyGroups) {
		if mm := reqName.FindStringSubmatch(s); mm != nil {
			out = append(out, mm[1])
		}
	}
	for _, d := range []map[string]any{m.Tool.Poetry.Dependencies, m.Tool.Poetry.DevDependencies} {
		for n := range d {
			if n != "python" {
				out = append(out, n)
			}
		}
	}
	for _, g := range m.Tool.Poetry.Group {
		for n := range g.Dependencies {
			out = append(out, n)
		}
	}
	return out
}

// pep621Specs rassemble les spécifications de dépendances (« requests>=2 ») du projet, de
// ses extras et de ses groupes (les inclusions de groupe, des tables, sont ignorées).
func pep621Specs(deps []string, optional map[string][]string, groups map[string][]any) []string {
	specs := slices.Clone(deps)
	for _, v := range optional {
		specs = append(specs, v...)
	}
	for _, g := range groups {
		for _, v := range g {
			if s, ok := v.(string); ok {
				specs = append(specs, s)
			}
		}
	}
	return specs
}

func tomlKeys(b []byte, tables ...string) []string {
	var m map[string]any
	if _, err := toml.Decode(string(b), &m); err != nil {
		return nil
	}
	var out []string
	for _, t := range tables {
		if d, ok := m[t].(map[string]any); ok {
			for n := range d {
				out = append(out, n)
			}
		}
	}
	return out
}

var gemLine = regexp.MustCompile(`^\s*gem\s+["']([^"']+)["']`)

func gemfileNames(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if m := gemLine.FindStringSubmatch(sc.Text()); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

type goReq struct {
	name     string
	indirect bool
}

func goRequires(b []byte) []goReq {
	var out []goReq
	block := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(l, "require ("):
			block = true
			continue
		case block && l == ")":
			block = false
			continue
		case strings.HasPrefix(l, "require "):
			l = strings.TrimSpace(strings.TrimPrefix(l, "require "))
		case !block:
			continue
		}
		f := strings.Fields(l)
		if len(f) >= 2 {
			out = append(out, goReq{name: f[0], indirect: strings.Contains(l, "// indirect")})
		}
	}
	return out
}
