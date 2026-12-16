package bump

import (
	"bytes"
	"errors"
	"io"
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

// ScanDir repère les composants versionnés d'un dépôt d'infrastructure.
func ScanDir(root, repo string) ([]Dep, error) {
	var deps []Dep
	helmRepos := map[string]string{} // nom du HelmRepository → URL
	type pendingHelm struct {
		d       Dep
		srcName string
	}
	var pending []pendingHelm

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		name := d.Name()
		lower := strings.ToLower(name)
		ext := filepath.Ext(lower)
		switch {
		case ext == ".yaml" || ext == ".yml":
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			var found []Dep
			if strings.Contains(rel, ".github/workflows/") {
				found = append(found, extractActions(b)...)
			}
			if lower == "requirements.yml" || lower == "requirements.yaml" || strings.Contains(string(b), "collections:") || strings.Contains(string(b), "roles:") {
				found = append(found, extractAnsible(b)...)
			}
			y := extractYAML(b)
			for url, n := range y.helmRepos {
				helmRepos[n] = url
			}
			found = append(found, y.deps...)
			for _, h := range y.helm {
				h.d.File, h.d.Repo = rel, repo
				pending = append(pending, pendingHelm{h.d, h.srcName})
			}
			for _, f := range found {
				f.File, f.Repo = rel, repo
				deps = append(deps, f)
			}
		case ext == ".tf":
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			for _, f := range extractTerraform(b) {
				f.File, f.Repo = rel, repo
				deps = append(deps, f)
			}
		case lower == "dockerfile" || strings.HasPrefix(lower, "dockerfile.") || strings.HasSuffix(lower, ".dockerfile") || lower == "containerfile":
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			for _, f := range extractDockerfile(b) {
				f.File, f.Repo = rel, repo
				deps = append(deps, f)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, p := range pending {
		if u, ok := helmRepos[p.srcName]; ok {
			p.d.Registry = u
			deps = append(deps, p.d)
		}
	}
	return deps, nil
}

type yamlResult struct {
	deps []Dep
	helm []struct {
		d       Dep
		srcName string
	}
	helmRepos map[string]string // URL → nom (inversé plus haut)
}

var errNotYAML = errors.New("pas du YAML")

// extractYAML parcourt tous les documents d'un fichier YAML (manifestes Kubernetes,
// Flux, Kustomize, docker-compose).
func extractYAML(b []byte) yamlResult {
	res := yamlResult{helmRepos: map[string]string{}}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			break // fichier non YAML (gabarit Helm…) : on garde ce qui a été lu
		}
		if len(doc.Content) == 0 {
			continue
		}
		root := doc.Content[0]
		kind := scalar(mapGet(root, "kind"))
		owner := scalar(mapGet(mapGet(root, "metadata"), "name"))
		ns := scalar(mapGet(mapGet(root, "metadata"), "namespace"))
		first, firstHelm := len(res.deps), len(res.helm)
		switch kind {
		case "HelmRepository":
			spec := mapGet(root, "spec")
			name := scalar(mapGet(mapGet(root, "metadata"), "name"))
			if u := scalar(mapGet(spec, "url")); u != "" && name != "" {
				res.helmRepos[strings.TrimRight(u, "/")] = name
			}
		case "HelmRelease":
			cs := mapGet(mapGet(mapGet(root, "spec"), "chart"), "spec")
			ver := mapGet(cs, "version")
			chart := scalar(mapGet(cs, "chart"))
			src := scalar(mapGet(mapGet(cs, "sourceRef"), "name"))
			if ver != nil && chart != "" && isExact(scalar(ver)) {
				res.helm = append(res.helm, struct {
					d       Dep
					srcName string
				}{Dep{Kind: KindHelm, Name: chart, Current: scalar(ver), Line: ver.Line}, src})
			}
			// Image écrite dans les values : image: {repository, tag} (Infisical, Bitnami…).
			if vals := mapGet(mapGet(root, "spec"), "values"); vals != nil {
				walk(vals, func(key string, v *yaml.Node) {
					if !strings.HasSuffix(strings.ToLower(key), "image") || v.Kind != yaml.MappingNode {
						return
					}
					repo := scalar(mapGet(v, "repository"))
					t := mapGet(v, "tag")
					if repo == "" || t == nil || t.Kind != yaml.ScalarNode {
						return
					}
					cur := strings.TrimSpace(t.Value)
					if cur == "" || cur == "latest" || strings.ContainsAny(cur, "${}") {
						return
					}
					if reg := scalar(mapGet(v, "registry")); reg != "" {
						repo = strings.TrimRight(reg, "/") + "/" + repo
					}
					res.deps = append(res.deps, Dep{Kind: KindImage, Name: repo, Current: cur, Line: t.Line})
				})
			}
		case "OCIRepository":
			spec := mapGet(root, "spec")
			url := strings.TrimPrefix(scalar(mapGet(spec, "url")), "oci://")
			tag := mapGet(mapGet(spec, "ref"), "tag")
			if tag != nil && url != "" && isExact(scalar(tag)) {
				res.deps = append(res.deps, Dep{Kind: KindImage, Name: url, Current: scalar(tag), Line: tag.Line})
			}
		}
		// Kustomize : images: [{name, newName, newTag}]
		if imgs := mapGet(root, "images"); imgs != nil && imgs.Kind == yaml.SequenceNode {
			for _, it := range imgs.Content {
				tag := mapGet(it, "newTag")
				if tag == nil {
					continue
				}
				n := scalar(mapGet(it, "newName"))
				if n == "" {
					n = scalar(mapGet(it, "name"))
				}
				if n != "" && scalar(tag) != "" {
					res.deps = append(res.deps, Dep{Kind: KindImage, Name: n, Current: scalar(tag), Line: tag.Line})
				}
			}
		}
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
	return res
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
		return ref, "latest", true // sans tag : équivaut à latest
	}
	return ref[:colon], ref[colon+1:], true
}

var tfBlock = regexp.MustCompile(`(?m)^\s*(?:source|version)\s*=`)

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
	var deps []Dep
	lines := strings.Split(string(b), "\n")
	depth, mode, provDepth := 0, "", -1
	var curSrc string
	var srcLine int
	flush := func() { curSrc, srcLine = "", 0 }
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		switch {
		case tfModule.MatchString(ln):
			mode, provDepth = "module", depth+1
			flush()
		case tfReqProv.MatchString(ln):
			mode, provDepth = "providers", depth+1
		case mode == "providers" && depth == provDepth && tfProvDef.MatchString(ln):
			mode, provDepth = "provider", depth+1
			flush()
		}
		switch mode {
		case "module", "provider":
			if m := tfSource.FindStringSubmatch(ln); m != nil {
				curSrc, srcLine = m[1], i+1
			}
			if m := tfVersion.FindStringSubmatch(ln); m != nil && curSrc != "" {
				kind := KindProvider
				if mode == "module" {
					kind = KindModule
				}
				if isRegistrySource(curSrc, kind) && isExact(m[2]) {
					deps = append(deps, Dep{Kind: kind, Name: curSrc, Current: m[2], Constraint: m[1], Line: i + 1})
				}
			}
		}
		depth += strings.Count(ln, "{") - strings.Count(ln, "}")
		if (mode == "module" || mode == "provider") && depth < provDepth {
			if mode == "provider" {
				mode, provDepth = "providers", provDepth-1
			} else {
				mode, provDepth = "", -1
			}
			flush()
		} else if mode == "providers" && depth < provDepth {
			mode, provDepth = "", -1
		}
	}
	_ = srcLine
	return deps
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
		if m == nil || strings.EqualFold(m[1], "scratch") {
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
