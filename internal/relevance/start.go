package relevance

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Lanceurs de scripts de package.json, et la distribution la plus courante.
const (
	npm    = "npm"
	yarn   = "yarn"
	bun    = "bun"
	debian = "debian"
	ubuntu = "ubuntu"
	exe    = "exec"
	start  = "start"
)

// devServer : un paquet npm qui porte un serveur de développement, et ce qui, dans le texte
// d'une faille, vise ce serveur (touches) plutôt que ce qu'il produit au build (spares, nil :
// rien). Seuls les paquets vérifiés à la main figurent ici.
type devServer struct {
	touches, spares *regexp.Regexp
}

var devServers = map[string]devServer{
	// Les avis de vite visent presque tous son serveur (vite dev, vite preview) : server.fs,
	// le WebSocket du rechargement, launch-editor, les middlewares. Un avis sur le code qu'il
	// produit (DOM clobbering dans un bundle) reste à examiner.
	"vite": {
		touches: regexp.MustCompile(`(?i)\b(dev(elopment)?[- ]server|server\.fs|vite (dev|serve|preview)|preview server|websocket|launch-editor|middleware|optimized deps|hmr|--host)\b`),
		spares:  regexp.MustCompile(`(?i)\b(build output|bundled? (code|output|scripts?|files?)|dom clobbering|vite build|production build|ssr build)\b`),
	},
	// Rien d'autre qu'un serveur de développement.
	"webpack-dev-server": {
		touches: regexp.MustCompile(`.`),
	},
}

// WantsStart : la pertinence de ce paquet dépend de la commande que lance le conteneur
// (Input.Start). Pour les autres, inutile de la passer : le calcul reste partagé.
func WantsStart(ecosystem, pkg string) bool {
	_, ok := devServers[pkg]
	return ok && ecosystem == npm
}

// devServer : la faille vise le serveur de développement d'un paquet, et le conteneur exécute
// (commande connue en entier, scripts compris) un serveur de production connu (ProdServer). Un
// fait (la commande lue), qui vaut aussi pour une faille exploitée en vrai : le serveur visé ne
// tourne pas. « node server.js » ne conclut rien : le serveur SSR de Vite (Remix, SvelteKit,
// Nuxt, le guide de Vite) y lance son serveur de dev dès que NODE_ENV n'est pas production.
func (as *assessment) devServer(in Input) {
	if !in.Container || in.Start == "" || !WantsStart(in.Ecosystem, in.Package) {
		return
	}
	ds := devServers[in.Package]
	text := in.Summary + " " + in.Details
	if !ds.touches.MatchString(text) || (ds.spares != nil && ds.spares.MatchString(text)) || DevServerStarted(in.Start) {
		return
	}
	run := in.Start
	if i := strings.LastIndex(run, " → "); i >= 0 {
		run = run[i+len(" → "):] // ce que le conteneur exécute au bout des scripts
	}
	if !ProdServer(run) {
		return
	}
	why := "Pas de serveur de dev (" + clip(run, 24) + ")"
	if in.Facts.Path != "" {
		why += ", via " + clipPath(in.Facts.Path, 89-len([]rune(why))-len(", via "))
	}
	why += "."
	as.detectedUnlikely = append(as.detectedUnlikely, Reason{"dev_server_not_started", why, Detected})
}

// devWords : les mots d'une commande qui lancent (ou peuvent lancer) un serveur de
// développement : le programme lui-même, ou les sous-commandes et scripts qui le font
// (next dev, strapi develop, astro preview, npm run serve, --watch).
var devWords = map[string]bool{
	"vite": true, "vite-node": true, "webpack-dev-server": true, "dev": true, "develop": true, "development": true,
	"preview": true, "serve": true, "watch": true, "--watch": true, "hmr": true, "storybook": true,
}

// DevServerStarted : la commande (StartCommand) peut lancer un serveur de développement. Un mot
// suffit, dans la commande comme dans les scripts qu'elle appelle : « npm run dev »,
// « vite:dev », « NODE_ENV=development ».
func DevServerStarted(cmd string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(cmd), func(r rune) bool {
		return r == ' ' || r == '\t' || r == '=' || r == ':' || r == '&' || r == ';' || r == '|' || r == '"' || r == '\'' || r == '(' || r == ')' || r == '→'
	}) {
		if devWords[w] || devWords[path.Base(w)] {
			return true
		}
	}
	return false
}

// prodServers : programmes qui servent une application construite, sans serveur de
// développement, et la sous-commande qui le fait ("" : toutes). Vérifiés un à un : next start,
// nuxt start (Nitro), strapi start (l'admin est construite d'avance), remix-serve et
// react-router-serve (le build), et les serveurs web qui servent des fichiers.
var prodServers = map[string]string{
	"next": start, "nuxt": start, "nuxi": start, "strapi": start,
	"remix-serve": "", "react-router-serve": "",
	"nginx": "", "caddy": "", "httpd": "", "httpd-foreground": "", "apache2": "", "apache2-foreground": "", "lighttpd": "",
}

// nitroEntry : la sortie de Nitro (Nuxt, Analog, SolidStart), lancée par node, sans Vite.
var nitroEntry = regexp.MustCompile(`(^|/)\.output/server/index\.mjs$`)

// ProdServer : la dernière commande d'une chaîne (StartCommand) est un serveur de production
// connu (prodServers), lancé directement ou par node (« node ./node_modules/.bin/strapi
// start »). Tout le reste, « node server.js » compris, est inconnu.
func ProdServer(cmd string) bool {
	argv := SplitCommand(cmd)
	for len(argv) > 0 && isAssign(argv[0]) {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		return false
	}
	if p := path.Base(argv[0]); (p == "node" || p == bun) && len(argv) > 1 {
		if nitroEntry.MatchString(argv[1]) {
			return true
		}
		argv = argv[1:]
	}
	sub, ok := prodServers[path.Base(argv[0])]
	return ok && (sub == "" || argAt(argv, 1) == sub)
}

// StartCommand : la commande qu'exécute un conteneur, avec la sémantique de Kubernetes
// (command remplace l'ENTRYPOINT de l'image et, sans args, son CMD ; args remplace le CMD),
// et les scripts de package.json qu'elle appelle dépliés : « npm start → node dist/main.js ».
// Vide quand une partie en est inconnue : commande absente, script introuvable, ou script
// shell de l'image (son contenu n'est pas lu).
func StartCommand(entrypoint, cmd, command, args []string, scripts map[string]string) string {
	var argv []string
	switch {
	case command != nil:
		argv = slices.Concat(command, args)
	case args != nil:
		argv = slices.Concat(entrypoint, args)
	default:
		argv = slices.Concat(entrypoint, cmd)
	}
	if len(argv) == 0 {
		return ""
	}
	sr := scriptRunner{scripts: scripts}
	parts, ok := sr.argv(argv, 0)
	if !ok {
		return ""
	}
	return strings.Join(parts, " → ")
}

// scriptRunner déplie une commande à travers les lanceurs connus.
type scriptRunner struct {
	scripts map[string]string
}

// maxScriptDepth borne les scripts qui s'appellent les uns les autres.
const maxScriptDepth = 4

// argv : la commande telle qu'écrite, puis ce qu'elle exécute ; faux si une partie est inconnue.
func (sr scriptRunner) argv(argv []string, depth int) ([]string, bool) {
	argv = unwrap(argv)
	shown := strings.Join(argv, " ") // avec ses variables : NODE_ENV=development compte
	for len(argv) > 0 && isAssign(argv[0]) {
		argv = argv[1:]
	}
	if len(argv) == 0 {
		return nil, false
	}
	prog := path.Base(argv[0])
	switch {
	case (prog == "sh" || prog == "bash" || prog == "ash" || prog == "dash") && len(argv) >= 3 && argv[1] == "-c":
		return sr.shell(strings.Join(argv[2:], " "), depth)
	case strings.HasSuffix(prog, ".sh") || configLaunchers[prog]:
		return nil, false // script de l'image, ou programme qui lance ce que dit sa configuration
	}
	name, bin, ok := runScript(prog, argv[1:], sr.scripts)
	if !ok {
		return nil, false
	}
	if bin != nil {
		inner, ok := sr.argv(bin, depth)
		return append([]string{shown}, inner...), ok
	}
	if name == "" {
		return []string{shown}, true // un programme, pas un lanceur de scripts
	}
	return sr.script(shown, name, depth)
}

// script : le script name du package.json, avec ses scripts pre et post, que npm enchaîne.
func (sr scriptRunner) script(shown, name string, depth int) ([]string, bool) {
	out := []string{shown}
	for _, n := range []string{"pre" + name, name, "post" + name} {
		body, found := sr.scripts[n]
		if !found {
			if n == name {
				return nil, false
			}
			continue
		}
		if depth >= maxScriptDepth {
			return nil, false
		}
		inner, ok := sr.shell(body, depth+1)
		if !ok {
			return nil, false
		}
		out = append(out, inner...)
	}
	return out, true
}

// configLaunchers : programmes qui lancent ce que dit un fichier de configuration (ecosystem
// de pm2, Procfile, Makefile, turbo.json…), qu'Argonis ne lit pas : rien n'est conclu.
var configLaunchers = map[string]bool{
	"pm2": true, "pm2-runtime": true, "forever": true, "nodemon": true, "supervisord": true, "s6-svscan": true, "runsvdir": true,
	"foreman": true, "honcho": true, "overmind": true, "make": true, "turbo": true, "nx": true, "lerna": true, "just": true, "task": true,
}

// shell : une ligne de shell (« npm run build && node dist/main.js ») : chaque commande doit
// être connue.
func (sr scriptRunner) shell(line string, depth int) ([]string, bool) {
	var out []string
	for _, seg := range shellSplit.Split(line, -1) {
		f := SplitCommand(seg)
		if len(f) == 0 {
			continue
		}
		inner, ok := sr.argv(f, depth)
		if !ok {
			return nil, false
		}
		out = append(out, inner...)
	}
	return out, len(out) > 0
}

var shellSplit = regexp.MustCompile(`&&|\|\||;|\|`)

// Ce qui ne fait que lancer la commande suivante : les programmes d'init (et leurs options),
// env, et l'entrée de l'image officielle de Node, qui exécute ses arguments ; su-exec et gosu
// prennent d'abord un utilisateur.
var (
	initWrappers = map[string]bool{"tini": true, "dumb-init": true, exe: true, "--": true}
	nodeEntries  = map[string]bool{"docker-entrypoint.sh": true, "/usr/local/bin/docker-entrypoint.sh": true, "env": true}
	userWrappers = map[string]bool{"su-exec": true, "gosu": true}
)

// unwrap retire ce qui ne fait que lancer la commande suivante (voir initWrappers).
func unwrap(argv []string) []string {
	for len(argv) > 0 {
		a := argv[0]
		switch p := path.Base(a); {
		case initWrappers[p]:
			argv = argv[1:]
			for len(argv) > 0 && strings.HasPrefix(argv[0], "-") && argv[0] != "--" {
				argv = argv[1:]
			}
		case nodeEntries[a] || p == "env":
			argv = argv[1:]
		case userWrappers[p]:
			if len(argv) < 2 {
				return nil
			}
			argv = argv[2:]
		default:
			return argv
		}
	}
	return nil
}

// runScript : pour un lanceur de scripts (npm, yarn, pnpm, bun), le script appelé (name), ou
// la commande d'un paquet qu'il exécute (bin) ; ok faux pour une forme inconnue. Pour un autre
// programme, name et bin sont vides.
func runScript(prog string, args []string, scripts map[string]string) (name string, bin []string, ok bool) {
	switch prog {
	case "npx", "pnpx", "bunx":
		return "", args, len(args) > 0
	case npm:
		return npmScript(args)
	case yarn, "pnpm", bun:
		return runnerScript(prog, args, scripts)
	}
	return "", nil, true
}

// argAt : l'argument i, vide s'il manque.
func argAt(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

// npmScript : npm start, npm run x, npm exec x.
func npmScript(args []string) (name string, bin []string, ok bool) {
	switch a := argAt(args, 0); a {
	case start, "test", "stop", "restart":
		return a, nil, true
	case "run", "run-script":
		return argAt(args, 1), nil, argAt(args, 1) != ""
	case exe, "x":
		return "", args[1:], len(args) > 1
	}
	return "", nil, false
}

// runnerScript : yarn, pnpm et bun, qui lancent aussi un script par son seul nom (yarn build).
func runnerScript(prog string, args []string, scripts map[string]string) (name string, bin []string, ok bool) {
	switch a := argAt(args, 0); {
	case a == "run":
		return argAt(args, 1), nil, argAt(args, 1) != ""
	case a == exe || a == "dlx" || a == "x":
		return "", args[1:], len(args) > 1
	case a == start || (a != "" && scripts[a] != ""):
		return a, nil, true
	case prog == bun && (strings.HasSuffix(a, ".js") || strings.HasSuffix(a, ".ts")):
		return "", nil, true // bun lance un fichier
	}
	return "", nil, false
}

// glibcDistros : distributions dont la bibliothèque C est la glibc (vérifiées une à une).
// Alpine (musl) n'y est pas, ni Alpaquita, qui livre les deux.
var glibcDistros = map[string]bool{
	debian: true, ubuntu: true, "red hat": true, "rocky linux": true, "almalinux": true, "suse": true, "opensuse": true,
	"mageia": true, "fedora": true,
}

// muslOnlyRe : l'avis dit que la faille ne se produit qu'avec musl : « when musl libc is used »
// (sshd), « only on musl », « musl-only ». « only » est collé à musl : « only the parser is
// affected » ne dit rien de la libc. Une simple mention (« on musl-based systems »,
// « demonstrated on musl ») ne suffit pas : elle n'exclut pas les autres bibliothèques C.
var muslOnlyRe = regexp.MustCompile(`(?i)\bwhen\b[^.]{0,30}\bmusl( libc)? is (used|in use)\b|\bonly (on |with |under |in |for |affects |)musl\b|\bmusl[- ]only\b|\bexclusive(ly)? (to|on|with) musl\b`)

// notOnlyMuslRe : le texte laisse d'autres bibliothèques C possibles (glibc citée, « other C
// libraries may also be affected », « likely exploitable elsewhere », « not only musl »,
// « not limited to musl ») : rien n'est conclu.
var notOnlyMuslRe = regexp.MustCompile(`(?i)\bglibc\b|\bgnu (c library|libc)\b|\b(other|also|elsewhere|likely|may|might|could|possibly|potentially|not|beyond|including|regardless)\b|n't\b`)

// otherLibc : la faille ne vise que musl, sur une distribution à glibc. Un fait (la
// distribution), qui vaut aussi pour une faille exploitée en vrai : le code fautif ne se
// produit pas avec cette bibliothèque C.
func (as *assessment) otherLibc(in Input) {
	base, _, _ := strings.Cut(in.Ecosystem, ":")
	if !glibcDistros[strings.ToLower(base)] || strings.EqualFold(in.Package, "musl") {
		return
	}
	if !containsFold(in.Summary, "musl") && !containsFold(in.Details, "musl") {
		return
	}
	text := in.Summary + " " + in.Details
	if !muslOnlyRe.MatchString(text) || notOnlyMuslRe.MatchString(text) {
		return
	}
	as.detectedUnused = append(as.detectedUnused, Reason{"other_libc", "Ne concerne que musl : " + base + " utilise la glibc.", Detected})
}

// SplitCommand découpe une commande écrite d'un bloc (celle que Docker liste, une ligne de
// script) en arguments, guillemets simples et doubles retirés : « sh -c 'npm run start' » →
// sh, -c, npm run start.
func SplitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	in := false
	for _, r := range s {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			cur.WriteRune(r)
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if in {
				out = append(out, cur.String())
				cur.Reset()
				in = false
			}
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if in {
		out = append(out, cur.String())
	}
	return out
}

// isAssign : « NODE_ENV=production », une variable posée avant la commande.
func isAssign(a string) bool {
	i := strings.IndexByte(a, '=')
	return i > 0 && !strings.HasPrefix(a, "-") && !strings.ContainsAny(a[:i], "/.")
}

// scriptRunners : les programmes qui lancent les scripts d'un package.json.
var scriptRunners = map[string]bool{npm: true, yarn: true, "pnpm": true, bun: true}

// UsesScripts : une de ces commandes passe par un lanceur de scripts (npm, yarn, pnpm, bun) :
// les scripts du package.json de l'image sont alors à lire pour savoir ce qu'elle lance.
func UsesScripts(parts ...[]string) bool {
	for _, p := range parts {
		for _, a := range p {
			for _, w := range SplitCommand(a) {
				if scriptRunners[path.Base(w)] {
					return true
				}
			}
		}
	}
	return false
}
