package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
)

// Ces tests tiennent la documentation à jour du code : une commande, une option, une variable
// ou un lien faux dans la doc est un défaut, comme un test qui échoue.

const repoRoot = "../.."

// docFiles : le README et les pages de docs/ (sans les notes de conception, archives datées).
func docFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(repoRoot, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	return append(files, filepath.Join(repoRoot, "README.md"))
}

func readDoc(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// proseAndCode sépare un document Markdown en lignes de texte et lignes de blocs de code.
func proseAndCode(doc string) (prose, code []string) {
	in := false
	for l := range strings.SplitSeq(doc, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			in = !in
			continue
		}
		if in {
			code = append(code, l)
		} else {
			prose = append(prose, l)
		}
	}
	return prose, code
}

var (
	linkRe    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	headingRe = regexp.MustCompile(`^#{1,6}\s+(.+?)\s*$`)
	mdLinkRe  = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

// slug : l'ancre que GitHub donne à un titre (minuscules, ponctuation retirée, espaces en tirets).
func slug(title string) string {
	title = mdLinkRe.ReplaceAllString(title, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(title) {
		switch {
		case unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

// anchors : les ancres des titres d'un document.
func anchors(doc string) map[string]bool {
	prose, _ := proseAndCode(doc)
	out := map[string]bool{}
	for _, l := range prose {
		if m := headingRe.FindStringSubmatch(l); m != nil {
			base := slug(m[1])
			s := base
			for n := 1; out[s]; n++ { // titres en double : -1, -2…
				s = base + "-" + strconv.Itoa(n)
			}
			out[s] = true
		}
	}
	return out
}

// repoFiles rend les fichiers du dépôt dont l'extension est dans exts, sans les dossiers de
// construction, de dépendances, de sessions ni de données de test. Les journaux des versions
// (CHANGELOG.md) racontent le passé : leurs liens ne sont pas vérifiés.
func repoFiles(t *testing.T, exts ...string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "target", "testdata", "dist", "build":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "CHANGELOG.md" && slices.Contains(exts, filepath.Ext(path)) {
			out = append(out, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestDocLinks : chaque lien relatif d'un fichier Markdown du dépôt (README, docs/, deploy/,
// desktop/…) mène à un fichier qui existe, et chaque ancre à un titre de ce fichier.
func TestDocLinks(t *testing.T) {
	for _, file := range repoFiles(t, ".md") {
		doc := readDoc(t, file)
		prose, _ := proseAndCode(doc)
		for _, l := range prose {
			for _, m := range linkRe.FindAllStringSubmatch(l, -1) {
				target := m[1]
				if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				path, anchor, _ := strings.Cut(target, "#")
				full := file
				if path != "" {
					full = filepath.Join(filepath.Dir(file), path)
				}
				if _, err := os.Stat(full); err != nil {
					t.Errorf("%s : lien %q vers un fichier absent", rel(file), target)
					continue
				}
				if anchor != "" && strings.HasSuffix(full, ".md") && !anchors(readDoc(t, full))[anchor] {
					t.Errorf("%s : ancre %q absente de %s", rel(file), anchor, rel(full))
				}
			}
		}
	}
}

func rel(p string) string { return strings.TrimPrefix(filepath.ToSlash(p), repoRoot+"/") }

var (
	inlineCodeRe = regexp.MustCompile("`([^`]+)`")
	envPrefixRe  = regexp.MustCompile(`^(?:sudo\s+)?(?:[A-Z_][A-Z0-9_]*=\S*\s+)*`)
	usageSubRe   = regexp.MustCompile(`(?m)^\s+(?:sudo )?argonis ([a-z]+) ([a-z][a-z|-]*)`)
	flagRe       = regexp.MustCompile(`^--([a-z][a-z-]*)`)
)

// docCommands : les commandes `argonis …` écrites dans un document (blocs de code et code en
// ligne), sans « sudo » ni variables en tête.
func docCommands(doc string) []string {
	prose, code := proseAndCode(doc)
	candidates := slices.Clone(code)
	for _, l := range prose {
		for _, m := range inlineCodeRe.FindAllStringSubmatch(l, -1) {
			candidates = append(candidates, m[1])
		}
	}
	var out []string
	for _, c := range candidates {
		c = envPrefixRe.ReplaceAllString(strings.TrimSpace(c), "")
		for _, p := range []string{"./argonis ", "/usr/local/bin/argonis "} {
			if rest, ok := strings.CutPrefix(c, p); ok {
				c = "argonis " + rest
			}
		}
		if !strings.HasPrefix(c, "argonis ") {
			continue
		}
		c, _, _ = strings.Cut(c, " #") // commentaire
		out = append(out, c)
	}
	return out
}

// cmdSources : le code des sous-commandes, où chaque option est déclarée par son nom.
func cmdSources(t *testing.T) string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			b.WriteString(readDoc(t, f))
		}
	}
	return b.String()
}

// TestDocCommands : chaque commande `argonis …` de la doc existe, avec sa sous-commande et ses
// options.
func TestDocCommands(t *testing.T) {
	cmds := commands()
	subs := map[string][]string{} // sous-commandes tirées de l'aide : node list, passkey add…
	for _, m := range usageSubRe.FindAllStringSubmatch(usage, -1) {
		subs[m[1]] = append(subs[m[1]], strings.Split(m[2], "|")...)
	}
	src := cmdSources(t)
	seen := 0
	for _, file := range docFiles(t) {
		for _, c := range docCommands(readDoc(t, file)) {
			seen++
			words := strings.Fields(c)
			if len(words) < 2 {
				t.Errorf("%s : commande incomplète %q", rel(file), c)
				continue
			}
			if _, ok := cmds[words[1]]; !ok {
				t.Errorf("%s : %q : « %s » n'est pas une commande d'argonis", rel(file), c, words[1])
				continue
			}
			if want, ok := subs[words[1]]; ok {
				if len(words) < 3 || !slices.Contains(want, strings.Split(words[2], "|")[0]) {
					t.Errorf("%s : %q : sous-commande attendue parmi %v", rel(file), c, want)
				}
			}
			for _, w := range words[2:] {
				m := flagRe.FindStringSubmatch(strings.TrimLeft(w, "["))
				if len(m) == 2 && !strings.Contains(src, `"`+m[1]+`"`) && !strings.Contains(src, `"--`+m[1]+`"`) {
					t.Errorf("%s : %q : l'option --%s n'existe pas", rel(file), c, m[1])
				}
			}
		}
	}
	if seen < 50 {
		t.Fatalf("%d commandes lues dans la doc : la lecture est cassée", seen)
	}
}

// docVar : une ligne de docs/variables.md.
type docVar struct {
	names   []string
	def     string
	setting string
}

var (
	varRe      = regexp.MustCompile(`ARGONIS_[A-Z][A-Z0-9_]*`)
	settingRe  = regexp.MustCompile("`([a-z_]+\\.[a-z_]+)`")
	defaultRe  = regexp.MustCompile(`(?:env|envEvery)\("(ARGONIS_[A-Z0-9_]+)", "([^"]+)"`)
	boolDefRe  = regexp.MustCompile(`envBool\("(ARGONIS_[A-Z0-9_]+)", (true|false)\)`)
	secretRe   = regexp.MustCompile(`secret\("(ARGONIS_[A-Z0-9_]+)"\)`)
	shellVarRe = regexp.MustCompile(`\$\{(ARGONIS_[A-Z0-9_]+)`)
	intelURLRe = regexp.MustCompile(`Default\w*URL\s*=\s*"([^"]+)"`)
)

// docVariables lit les tableaux de docs/variables.md.
func docVariables(t *testing.T) []docVar {
	t.Helper()
	var out []docVar
	for l := range strings.SplitSeq(readDoc(t, filepath.Join(repoRoot, "docs", "variables.md")), "\n") {
		if !strings.HasPrefix(l, "| `ARGONIS_") {
			continue
		}
		cells := strings.Split(strings.Trim(l, "|"), "|")
		if len(cells) != 4 {
			t.Fatalf("variables.md : quatre colonnes attendues : %q", l)
		}
		v := docVar{names: varRe.FindAllString(cells[0], -1), def: cells[1]}
		if m := settingRe.FindStringSubmatch(cells[2]); m != nil {
			v.setting = m[1]
		}
		out = append(out, v)
	}
	return out
}

// codeVariables : les variables ARGONIS_* que lisent le binaire et le script d'installation.
func codeVariables(t *testing.T) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, dir := range []string{"cmd", "internal", "deploy"} {
		err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			src := readDoc(t, p)
			for _, v := range varRe.FindAllString(src, -1) {
				out[v] = true
			}
			for _, m := range secretRe.FindAllStringSubmatch(src, -1) {
				out[m[1]+"_FILE"] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range shellVarRe.FindAllStringSubmatch(readDoc(t, filepath.Join(repoRoot, "install.sh")), -1) {
		out[m[1]] = true
	}
	return out
}

// TestDocVariables : docs/variables.md nomme chaque variable lue par le code, et seulement
// celles-là, avec la valeur par défaut que le code lui donne.
func TestDocVariables(t *testing.T) {
	documented := map[string]docVar{}
	for _, v := range docVariables(t) {
		for _, n := range v.names {
			if _, dup := documented[n]; dup {
				t.Errorf("variables.md : %s figure deux fois", n)
			}
			documented[n] = v
		}
	}
	code := codeVariables(t)
	for n := range code {
		if _, ok := documented[n]; !ok {
			t.Errorf("variables.md : %s est lue par le code mais pas documentée", n)
		}
	}
	for n := range documented {
		if !code[n] {
			t.Errorf("variables.md : %s n'est lue nulle part", n)
		}
	}
	src := readDoc(t, filepath.Join(repoRoot, "internal", "config", "config.go"))
	defaults := map[string]string{}
	for _, m := range defaultRe.FindAllStringSubmatch(src, -1) {
		defaults[m[1]] = m[2]
	}
	for _, m := range boolDefRe.FindAllStringSubmatch(src, -1) {
		defaults[m[1]] = m[2]
	}
	if len(defaults) < 20 {
		t.Fatalf("%d valeurs par défaut lues dans config.go : la lecture est cassée", len(defaults))
	}
	for n, def := range defaults {
		if v, ok := documented[n]; ok && !strings.Contains(v.def, "`"+def+"`") {
			t.Errorf("variables.md : %s vaut `%s` par défaut dans config.go, la doc dit %q", n, def, strings.TrimSpace(v.def))
		}
	}
	// Les adresses par défaut des sources de failles (KEV, EPSS, NVD…) sont dans internal/intel.
	page := readDoc(t, filepath.Join(repoRoot, "docs", "variables.md"))
	intel, err := filepath.Glob(filepath.Join(repoRoot, "internal", "intel", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	urls := 0
	for _, f := range intel {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, m := range intelURLRe.FindAllStringSubmatch(readDoc(t, f), -1) {
			urls++
			if !strings.Contains(page, "`"+m[1]+"`") {
				t.Errorf("variables.md : l'adresse par défaut %s n'y figure pas", m[1])
			}
		}
	}
	if urls < 5 {
		t.Fatalf("%d adresses par défaut lues dans internal/intel : la lecture est cassée", urls)
	}
}

// sampleFor : une valeur acceptée pour la variable, différente de celle que donne l'environnement vide.
func sampleFor(name string, f settings.Field, before string) string {
	switch {
	case strings.Contains(f.Key, "interval"):
		return "7h"
	case strings.Contains(f.Key, "hour"):
		return "7"
	case f.Kind == settings.Bool && strings.HasSuffix(name, "_URL"):
		return "off"
	case f.Kind == settings.Bool:
		return map[bool]string{true: "false", false: "true"}[before == "true"]
	case f.Kind == settings.Select:
		for _, o := range f.Options {
			if o != before {
				return o
			}
		}
	}
	return "https://exemple.test/argonis"
}

// TestDocVariableSettings : le réglage nommé à côté d'une variable est bien celui qu'elle
// alimente (changer la variable change ce réglage, vu comme dans le dashboard), et chaque
// réglage du dashboard est nommé dans la page.
func TestDocVariableSettings(t *testing.T) {
	vars := docVariables(t)
	for _, v := range vars {
		for _, n := range v.names {
			t.Setenv(n, "")
		}
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	view := func(t *testing.T) map[string]settings.Current {
		t.Helper()
		cfg, err := config.FromEnv()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]settings.Current{}
		for _, c := range settings.View(cfg, nil) {
			out[c.Key] = c
		}
		return out
	}
	base := view(t)
	named := map[string]bool{}
	for _, v := range vars {
		if v.setting == "" {
			continue
		}
		named[v.setting] = true
		f, ok := settings.Lookup(v.setting)
		if !ok {
			t.Errorf("variables.md : le réglage %s n'existe pas", v.setting)
			continue
		}
		for _, n := range v.names {
			if strings.HasSuffix(n, "_FILE") {
				continue
			}
			t.Run(n, func(t *testing.T) {
				t.Setenv(n, sampleFor(n, f, base[f.Key].Value))
				if strings.HasPrefix(n, "ARGONIS_COOLIFY_") { // l'adresse et le jeton vont ensemble
					t.Setenv("ARGONIS_COOLIFY_URL", "https://coolify.exemple.test")
					t.Setenv("ARGONIS_COOLIFY_TOKEN", "jeton")
					t.Setenv(n, sampleFor(n, f, base[f.Key].Value))
				}
				if reflect.DeepEqual(view(t)[f.Key], base[f.Key]) {
					t.Errorf("variables.md : %s n'alimente pas le réglage %s", n, f.Key)
				}
			})
		}
	}
	page := readDoc(t, filepath.Join(repoRoot, "docs", "variables.md"))
	for _, f := range settings.Fields {
		if !named[f.Key] && !strings.Contains(page, "`"+f.Key+"`") {
			t.Errorf("variables.md : le réglage %s n'est pas nommé", f.Key)
		}
	}
}

// dashboardNames lit les noms que le dashboard affiche : les onglets de la navigation
// (layout.html) et ceux des réglages (sections de internal/web/settings.go).
func dashboardNames(t *testing.T) (nav, sections map[string]bool) {
	t.Helper()
	layout := readDoc(t, filepath.Join(repoRoot, "internal", "web", "templates", "layout.html"))
	nav = map[string]bool{}
	for _, m := range regexp.MustCompile(`<span>([^<{]+)</span>`).FindAllStringSubmatch(layout, -1) {
		nav[m[1]] = true
	}
	src := readDoc(t, filepath.Join(repoRoot, "internal", "web", "settings.go"))
	consts := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^const (\w+) = "([^"]+)"`).FindAllStringSubmatch(src, -1) {
		consts[m[1]] = m[2]
	}
	sections = map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\t\{[\w.]+, (?:"([^"]+)"|(\w+)), "`).FindAllStringSubmatch(src, -1) {
		label := m[1]
		if label == "" {
			label = consts[m[2]]
		}
		sections[label] = true
	}
	if len(nav) < 5 || len(sections) < 5 || !sections["Machines"] {
		t.Fatalf("noms du dashboard mal lus : navigation %v, réglages %v", nav, sections)
	}
	return nav, sections
}

// TestDocDashboardNames : la documentation désigne les pages et les onglets des réglages
// par le nom que le dashboard affiche (« Réglages › Machines », pas l'identifiant cluster).
func TestDocDashboardNames(t *testing.T) {
	nav, sections := dashboardNames(t)
	settingsRe := regexp.MustCompile(`Réglages › ([^›*,.;:()«»\x60\n]+?)(?: ›|\*\*|[,.;:()«»\x60]| (?:dit|montre|crée|fait)\b|$)`)
	tabRe := regexp.MustCompile(`onglet \*\*([^*]+)\*\*|onglet ([A-ZÀ-Ý][\p{L}' ]*?) des réglages|[Pp]age \*\*([^*]+)\*\*|réglage « ([^›»]+?) › `)
	seen := 0
	for _, path := range docFiles(t) {
		if filepath.Base(path) == "api.md" {
			continue
		}
		prose, _ := proseAndCode(readDoc(t, path))
		for i, l := range prose {
			for _, m := range settingsRe.FindAllStringSubmatch(l, -1) {
				seen++
				if name := strings.TrimSpace(m[1]); !sections[name] {
					t.Errorf("%s:%d : « Réglages › %s » : pas d'onglet de ce nom dans les réglages (%v)", rel(path), i+1, name, keys(sections))
				}
			}
			for _, m := range tabRe.FindAllStringSubmatch(l, -1) {
				seen++
				switch {
				case m[1] != "" && !nav[m[1]] && !sections[m[1]]:
					t.Errorf("%s:%d : onglet « %s » inconnu du dashboard", rel(path), i+1, m[1])
				case m[2] != "" && !sections[m[2]]:
					t.Errorf("%s:%d : « onglet %s des réglages » : pas d'onglet de ce nom (%v)", rel(path), i+1, m[2], keys(sections))
				case m[3] != "" && !nav[m[3]]:
					t.Errorf("%s:%d : page « %s » absente de la navigation (%v)", rel(path), i+1, m[3], keys(nav))
				case m[4] != "" && !sections[m[4]]:
					t.Errorf("%s:%d : réglage « %s › … » : pas d'onglet de ce nom dans les réglages (%v)", rel(path), i+1, m[4], keys(sections))
				}
			}
		}
	}
	if seen < 20 {
		t.Fatalf("seulement %d noms du dashboard trouvés dans la documentation", seen)
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestDocBumpTypes : quand la documentation dit ce que « bump apply » applique par défaut,
// elle cite chaque type de la valeur par défaut de --types.
func TestDocBumpTypes(t *testing.T) {
	src := readDoc(t, "bump.go")
	m := regexp.MustCompile(`fs\.String\("types", "([^"]+)"`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("valeur par défaut de --types introuvable dans bump.go")
	}
	types := strings.Split(m[1], ",")
	seen := 0
	for _, path := range docFiles(t) {
		for i, l := range strings.Split(readDoc(t, path), "\n") {
			if !strings.Contains(l, "bump apply") || strings.Contains(l, "--types") || !strings.Contains(l, "applique") {
				continue
			}
			seen++
			for _, ty := range types {
				if !regexp.MustCompile(`\b` + ty + `\b`).MatchString(l) {
					t.Errorf("%s:%d : « bump apply » applique par défaut %s, la ligne oublie « %s »", rel(path), i+1, m[1], ty)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("aucune ligne de la documentation ne dit ce que bump apply applique")
	}
}

// pathMentionRe : un chemin de documentation cité hors de Markdown, relatif à la racine du dépôt
// ou en adresse GitHub (blob/main), avec son ancre éventuelle.
var pathMentionRe = regexp.MustCompile(`(?:https://github\.com/LightInn/argonis/(?:blob|tree)/main/)?\b((?:docs|deploy|desktop)/[\w./-]*\.md|README\.md)(?:#([\w%-]+))?`)

// TestDocMentions : hors de Markdown (code, gabarits, chart, scripts), un renvoi à la
// documentation mène à un fichier et à une section qui existent, et plus rien ne renvoie au
// README pour une référence : il ne garde que l'installation et les premières minutes.
func TestDocMentions(t *testing.T) {
	seen := 0
	vague := regexp.MustCompile(`(?i)voir (?:le )?README(?: du projet)?\b|dans le README|README du projet`)
	for _, file := range repoFiles(t, ".go", ".html", ".yaml", ".yml", ".tpl", ".txt", ".sh", ".rs", ".toml", ".tf") {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		for i, l := range strings.Split(readDoc(t, file), "\n") {
			if vague.MatchString(l) {
				t.Errorf("%s:%d : renvoi au README, qui ne porte plus la référence : nommez la page de docs/", rel(file), i+1)
			}
			for _, m := range pathMentionRe.FindAllStringSubmatch(l, -1) {
				seen++
				full := filepath.Join(repoRoot, m[1])
				if _, err := os.Stat(full); err != nil {
					t.Errorf("%s:%d : renvoi à %s, absent", rel(file), i+1, m[1])
					continue
				}
				if m[2] != "" && !anchors(readDoc(t, full))[m[2]] {
					t.Errorf("%s:%d : section %q absente de %s", rel(file), i+1, m[2], m[1])
				}
			}
		}
	}
	if seen < 5 {
		t.Fatalf("seulement %d renvois à la documentation trouvés hors de Markdown", seen)
	}
}
