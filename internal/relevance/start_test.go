package relevance

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStartCommand(t *testing.T) {
	scripts := map[string]string{
		"start":      "strapi start",
		"prestart":   "node scripts/check-env.js",
		"dev":        "strapi develop",
		"start:prod": "NODE_ENV=production node dist/main.js",
		"serve":      "vite preview --host",
		"both":       "npm run build && npm run start:prod",
		"build":      "tsc -p .",
		"loop":       "npm run loop",
	}
	node := []string{"docker-entrypoint.sh"}
	for _, c := range []struct {
		name                           string
		entrypoint, cmd, command, args []string
		want                           string
		started                        bool
	}{
		{"image : node server.js", node, []string{"node", "server.js"}, nil, nil, "node server.js", false},
		{
			"npm start déplié, avec prestart", node,
			[]string{"npm", "start"},
			nil, nil,
			"npm start → node scripts/check-env.js → strapi start", false,
		},
		{"npm run dev", node, []string{"npm", "start"}, nil, []string{"npm", "run", "dev"}, "npm run dev → strapi develop", true},
		{
			"command du pod remplace l'image, sans son CMD", node,
			[]string{"npm", "run", "dev"},
			[]string{"node", "dist/main.js"},
			nil,
			"node dist/main.js", false,
		},
		{
			"variable d'environnement gardée", nil,
			[]string{"npm", "run", "start:prod"},
			nil, nil,
			"npm run start:prod → NODE_ENV=production node dist/main.js", false,
		},
		{"vite preview", nil, []string{"yarn", "serve"}, nil, nil, "yarn serve → vite preview --host", true},
		{
			"chaîne de scripts", nil,
			[]string{"pnpm", "run", "both"},
			nil, nil,
			"pnpm run both → npm run build → tsc -p . → npm run start:prod → NODE_ENV=production node dist/main.js", false,
		},
		{"sh -c", []string{"/bin/sh", "-c"}, []string{"npm start"}, nil, nil, "npm start → node scripts/check-env.js → strapi start", false},
		{"tini et su-exec", []string{"/sbin/tini", "-s", "--"}, []string{"su-exec", "node", "node", "server.js"}, nil, nil, "node server.js", false},
		{"script inconnu", nil, []string{"npm", "run", "absent"}, nil, nil, "", false},
		{"script shell de l'image", []string{"/app/entrypoint.sh"}, []string{"start"}, nil, nil, "", false},
		{"pm2 : sa configuration n'est pas lue", nil, []string{"pm2-runtime", "ecosystem.config.js"}, nil, nil, "", false},
		{"scripts qui bouclent", nil, []string{"npm", "run", "loop"}, nil, nil, "", false},
		{"aucune commande", nil, nil, nil, nil, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := StartCommand(c.entrypoint, c.cmd, c.command, c.args, scripts)
			if got != c.want {
				t.Fatalf("commande %q, attendu %q", got, c.want)
			}
			if got != "" && DevServerStarted(got) != c.started {
				t.Errorf("serveur de dev lancé : %v, attendu %v", !c.started, c.started)
			}
		})
	}
	if got := SplitCommand(`/bin/sh -c 'npm run start' "a b"`); !slices.Equal(got, []string{"/bin/sh", "-c", "npm run start", "a b"}) {
		t.Errorf("découpe : %q", got)
	}
}

// Issue 40 : les failles du serveur de développement de vite, sur une image qui ne le lance pas.
func TestDevServerNotStarted(t *testing.T) {
	old := time.Now().Add(-400 * 24 * time.Hour)
	base := Input{
		Ecosystem: "npm", Package: "vite", Version: "8.3.5", Container: true, KEV: true, EPSSKnown: true, EPSS: 0.59, Fixed: "8.3.7", Published: old,
		Summary: "Vite: Network-exposed development server permits remote code execution",
		Start:   "npm start → strapi start", Facts: PkgFacts{Path: "@strapi/strapi > @vitejs/plugin-react > vite"},
	}
	with := func(f func(*Input)) Input { in := base; f(&in); return in }
	for _, c := range []struct {
		name string
		in   Input
		want string
		code string
	}{
		{"KEV, serveur de dev non lancé", base, Unlikely, "dev_server_not_started"},
		{"server.fs", with(func(i *Input) { i.KEV, i.Summary = false, "Vite: `server.fs.deny` bypassed with queries" }), Unlikely, "dev_server_not_started"},
		{"launch-editor", with(func(i *Input) { i.KEV, i.Summary = false, "launch-editor: escapeCmdArgs() omits % escaping on Windows" }), Unlikely, "dev_server_not_started"},
		{"lancé par npm run dev", with(func(i *Input) { i.Start = "npm run dev → vite --host" }), Relevant, "kev"},
		{"strapi develop", with(func(i *Input) { i.Start = "npm start → strapi develop" }), Relevant, "kev"},
		{"commande inconnue", with(func(i *Input) { i.Start = "" }), Relevant, "kev"},
		{"code produit au build", with(func(i *Input) {
			i.KEV, i.Summary = false, "Vite DOM clobbering gadget found in vite bundled scripts that leads to XSS"
		}), Relevant, ""},
		{"sur l'hôte : rien n'est conclu", with(func(i *Input) { i.Container = false }), Relevant, "kev"},
		{"autre paquet npm", with(func(i *Input) { i.Package = "express" }), Relevant, "kev"},
		// Relecture : un serveur maison peut monter le serveur de dev de Vite (mode middleware).
		{"node server.js", with(func(i *Input) { i.Start = "node server.js" }), Relevant, "kev"},
		{"npm start, node server.js", with(func(i *Input) { i.Start = "npm start → NODE_ENV=production node server.js" }), Relevant, "kev"},
		{"programme inconnu", with(func(i *Input) { i.Start = "/app/bin/api" }), Relevant, "kev"},
		{"strapi par node", with(func(i *Input) {
			i.Start = "npm run start:production → NODE_ENV=production node ./node_modules/.bin/strapi start --no-build"
		}), Unlikely, "dev_server_not_started"},
		{"next start", with(func(i *Input) { i.Start = "npm start → next start -p 3000" }), Unlikely, "dev_server_not_started"},
		{"Nitro", with(func(i *Input) { i.Start = "node .output/server/index.mjs" }), Unlikely, "dev_server_not_started"},
		{"nginx", with(func(i *Input) { i.Start = "nginx -g daemon off;" }), Unlikely, "dev_server_not_started"},
		{"vite build --watch", with(func(i *Input) { i.Start = "npm run watch → vite build --watch" }), Unlikely, "dev_server_not_started"},
		{"vite build --watch & vite --host", with(func(i *Input) { i.Start = "npm run dev → vite build --watch & vite --host" }), Relevant, "dev_server_started"},
		{"vite build --watch & node server.js", with(func(i *Input) { i.Start = "npm run dev → vite build --watch & node server.js" }), Relevant, "kev"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Assess(c.in)
			if r.Level != c.want || (c.code != "" && !has(r, c.code)) {
				t.Fatalf("%s %v, attendu %s %s", r.Level, reasonCodes(r), c.want, c.code)
			}
		})
	}
	r := Assess(base)
	want := "Pas de serveur de dev (strapi start), via @strapi/strapi > @vitejs/plugin-react > vite."
	if r.Reasons[0].Text != want {
		t.Errorf("texte :\n%s\nattendu :\n%s", r.Reasons[0].Text, want)
	}
	if !WantsStart("npm", "vite") || WantsStart("npm", "express") || WantsStart("PyPI", "vite") {
		t.Error("WantsStart")
	}
}

// QA 10 : vite en devDependency, lancé par « npm run dev » (vite --host 0.0.0.0, port publié).
// La dépendance de développement tourne : ses failles restent pertinentes, KEV comprises. Sans
// commande qui prouve qu'il ne tourne pas, une faille KEV du serveur reste visible.
func TestDevServerStartedDevOnly(t *testing.T) {
	base := Input{
		Ecosystem: "npm", Package: "vite", Version: "8.3.5", Container: true, Exposed: true, KEV: true, Fixed: "8.3.7",
		Summary: "Vite: Network-exposed development server permits remote code execution",
		Start:   "npm run dev → vite --host 0.0.0.0", Facts: PkgFacts{DevOnly: true},
	}
	with := func(f func(*Input)) Input { in := base; f(&in); return in }
	for _, c := range []struct {
		name string
		in   Input
		want string
		code string
	}{
		{"npm run dev → vite, KEV", base, Relevant, "dev_server_started"},
		{"npm run dev → vite, non exploitée", with(func(i *Input) { i.KEV, i.Summary = false, "Vite: `server.fs.deny` bypassed with queries" }), Relevant, "dev_server_started"},
		{"code produit au build, serveur lancé", with(func(i *Input) {
			i.KEV, i.Summary = false, "Vite DOM clobbering gadget found in vite bundled scripts that leads to XSS"
		}), Relevant, "dev_server_started"},
		{"vite direct", with(func(i *Input) { i.Start = "vite" }), Relevant, "dev_server_started"},
		{"npx vite dev", with(func(i *Input) { i.Start = "npx vite dev --port 5173 → vite dev --port 5173" }), Relevant, "dev_server_started"},
		{"vite preview", with(func(i *Input) { i.Start = "yarn serve → vite preview --host" }), Relevant, "dev_server_started"},
		{"node bin/vite.js", with(func(i *Input) { i.Start = "node node_modules/vite/bin/vite.js --host" }), Relevant, "dev_server_started"},
		{"via vitest, mais lancé", with(func(i *Input) { i.Facts.Path = "vitest > vite" }), Relevant, "dev_server_started"},
		{"webpack serve", with(func(i *Input) {
			i.Package, i.Summary, i.Start = "webpack-dev-server", "webpack-dev-server source code theft", "npm start → webpack serve --mode development"
		}), Relevant, "dev_server_started"},
		// Doute : la KEV reste visible.
		{"KEV, commande inconnue", with(func(i *Input) { i.Start = "" }), Relevant, "dev_server_possible"},
		{"KEV, vite direct et node server.js", with(func(i *Input) { i.Start = "node server.js" }), Relevant, "dev_server_possible"},
		{"KEV, strapi develop", with(func(i *Input) {
			i.Start, i.Facts.Path = "npm start → strapi develop", "@strapi/strapi > @vitejs/plugin-react > vite"
		}), Relevant, "dev_server_possible"},
		// Ce que la commande prouve : dev_only tient.
		{"vite --mode build lance le serveur", with(func(i *Input) { i.Start = "vite --mode build --host" }), Relevant, "dev_server_started"},
		{"vite build ne lance pas de serveur", with(func(i *Input) { i.KEV, i.Start = false, "npm run build → vite build" }), Unlikely, "dev_only"},
		{"KEV, nginx", with(func(i *Input) { i.Start = "nginx -g daemon off;" }), Unlikely, "dev_only"},
		{"KEV, via vitest, node server.js", with(func(i *Input) { i.Start, i.Facts.Path = "node server.js", "vitest > vite" }), Unlikely, "dev_only"},
		// QA 11 : un appel de vite qui ne sert rien est concluant, même lancé par « npm run watch ».
		{"KEV, vite build --watch", with(func(i *Input) { i.Start = "npm run watch → vite build --watch" }), Unlikely, "dev_server_not_started"},
		{"KEV, vite build puis nginx", with(func(i *Input) { i.Start = "npm run build → vite build → nginx -g daemon off;" }), Unlikely, "dev_server_not_started"},
		{"KEV, vite optimize", with(func(i *Input) { i.Start = "npx vite optimize → vite optimize" }), Unlikely, "dev_server_not_started"},
		{"KEV, webpack --watch", with(func(i *Input) {
			i.Package, i.Summary, i.Start = "webpack-dev-server", "webpack-dev-server source code theft", "npm run watch → webpack --watch"
		}), Unlikely, "dev_server_not_started"},
		// Relecture de fca28ba : une commande en tâche de fond (« & ») n'est pas un appel seul.
		{"KEV, vite build --watch & vite --host", with(func(i *Input) {
			i.Start = "npm run dev → vite build --watch & vite --host"
		}), Relevant, "dev_server_started"},
		{"KEV, vite build --watch & node server.js", with(func(i *Input) {
			i.Start = "npm run dev → vite build --watch & node server.js"
		}), Relevant, "dev_server_possible"},
		{"KEV, node server.js & vite build --watch", with(func(i *Input) {
			i.Start = StartCommand(nil, []string{"sh", "-c", "node server.js & vite build --watch"}, nil, nil, nil)
		}), Relevant, "dev_server_possible"},
		{"KEV, vite build --watch&node server.js", with(func(i *Input) {
			i.Start = StartCommand(nil, []string{"npm", "run", "w"}, nil, nil, map[string]string{"w": "vite build --watch&node server.js"})
		}), Relevant, "dev_server_possible"},
		{"KEV, vite build --watch&vite", with(func(i *Input) { i.Start = "npm run w → vite build --watch&vite" }), Relevant, "dev_server_started"},
		{"KEV, vite build puis strapi develop", with(func(i *Input) { i.Start = "npm run build → vite build → strapi develop" }), Relevant, "dev_server_possible"},
		{"non exploitée, commande inconnue", with(func(i *Input) { i.KEV, i.Start = false, "" }), Unlikely, "dev_only"},
		{"KEV, faille du code produit, commande inconnue", with(func(i *Input) {
			i.Start, i.Summary = "", "Vite DOM clobbering gadget found in vite bundled scripts that leads to XSS"
		}), Unlikely, "dev_only"},
		{"sur l'hôte", with(func(i *Input) { i.Container = false }), Unlikely, "dev_only"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Assess(c.in)
			if r.Level != c.want || !has(r, c.code) {
				t.Fatalf("%s %v, attendu %s %s", r.Level, reasonCodes(r), c.want, c.code)
			}
		})
	}
	if r := Assess(base); r.Reasons[0].Text != "Le conteneur lance le serveur de dev (vite --host 0.0.0.0)." {
		t.Errorf("texte : %s", r.Reasons[0].Text)
	}
	if r := Assess(with(func(i *Input) { i.Start = "npm run watch → vite build --watch" })); r.Reasons[1].Text != "Pas de serveur de dev (vite build --watch)." {
		t.Errorf("texte de vite build --watch : %v", r.Reasons)
	}
	if r := Assess(with(func(i *Input) { i.Start = "yarn serve → vite preview --host" })); r.Reasons[0].Text != "Le conteneur lance le serveur de prévisualisation (vite preview --host)." {
		t.Errorf("texte de vite preview : %s", r.Reasons[0].Text)
	}
	// Sans correctif : le serveur lancé est un fait de la cible, pas seulement une menace ;
	// une simple possibilité, non.
	if r := Assess(with(func(i *Input) { i.Fixed = "" })); r.NoContext() {
		t.Errorf("serveur lancé, sans correctif : %v", reasonCodes(r))
	}
	if r := Assess(with(func(i *Input) { i.Fixed, i.Exposed, i.Start = "", false, "" })); !r.NoContext() {
		t.Errorf("serveur possible, sans correctif : %v", reasonCodes(r))
	}
}

// Issue 40 : le chemin d'une dépendance de développement se lit dans sa raison.
func TestDevOnlyPath(t *testing.T) {
	r := Assess(Input{Ecosystem: "npm", Package: "vite", Container: true, Facts: PkgFacts{DevOnly: true, Path: "vitest > vite"}})
	if r.Level != Unlikely || r.Reasons[0].Text != "Dépendance de développement, via vitest > vite." {
		t.Errorf("%s %+v", r.Level, r.Reasons)
	}
}

// Issue 41 : sshd sous musl, sur une image Debian où seul le client est installé.
func TestSSHDMuslOnDebian(t *testing.T) {
	in := Input{
		Ecosystem: "Debian:13", Package: "openssh", Version: "1:10.0p1-7", Container: true, KEV: true, EPSSKnown: true, EPSS: 0.9,
		Summary:   "sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM, allows remote code execution.",
		Published: time.Now().Add(-90 * 24 * time.Hour), Facts: PkgFacts{Binaries: []string{"openssh-client"}},
	}
	r := Assess(in)
	if r.Level != Unused || !has(r, "other_libc") || !has(r, "surface_not_installed") {
		t.Fatalf("%s %v", r.Level, reasonCodes(r))
	}
	for _, x := range r.Reasons {
		if x.Basis != Detected {
			t.Errorf("raison supposée : %+v", x)
		}
	}
	if got := r.Reasons[0].Text; got != "Ne concerne que musl : Debian utilise la glibc." {
		t.Errorf("libc : %s", got)
	}
	// Binaires inconnus : la libc suffit.
	in.Facts.Binaries = nil
	if r := Assess(in); r.Level != Unused || !has(r, "other_libc") {
		t.Errorf("sans binaires : %s %v", r.Level, reasonCodes(r))
	}
	// Alpine : musl, la faille compte.
	in.Ecosystem = "Alpine:v3.22"
	if r := Assess(in); r.Level != Relevant {
		t.Errorf("Alpine : %s %v", r.Level, reasonCodes(r))
	}
	// Un avis qui cite aussi la glibc n'est pas propre à musl.
	in.Ecosystem, in.Summary = "Debian:13", "Overflow in sshd with musl or glibc when PAM is disabled."
	if r := Assess(in); has(r, "other_libc") {
		t.Errorf("glibc citée : %v", reasonCodes(r))
	}
	// Une mention de musl, sans exclusivité dite, ne conclut rien (relecture).
	for _, txt := range []string{
		"Exploitation is easier on musl-based systems; other C libraries may also be affected.",
		"Demonstrated on musl systems, likely exploitable elsewhere.",
		"Remote code execution in sshd on musl-based systems.",
		"sshd built with musl allows remote code execution.",
		"Only reproduced on musl so far; other libcs may be affected.",
		// Relecture : une négation devant « only », ou un « only » qui ne porte pas sur musl.
		"The bug affects not only musl systems.",
		"Heap overflow that is not limited to musl; only the parser is affected.",
		"sshd on musl: only the privsep child is affected.",
		"This isn't specific to musl, only easier there.",
	} {
		in.Summary = txt
		if r := Assess(in); has(r, "other_libc") || r.Level == Unused {
			t.Errorf("%q : %s %v", txt, r.Level, reasonCodes(r))
		}
	}
	// Exclusivité dite : la règle s'applique.
	for _, txt := range []string{"Heap overflow in sshd, only on musl.", "A musl-only bug in sshd allows code execution.", "The overflow affects only musl builds of sshd."} {
		in.Summary = txt
		if r := Assess(in); !has(r, "other_libc") {
			t.Errorf("%q : %v", txt, reasonCodes(r))
		}
	}
	// Le paquet musl de Debian lui-même.
	in.Package, in.Summary = "musl", "Buffer overflow in musl iconv when musl libc is used."
	if r := Assess(in); has(r, "other_libc") {
		t.Errorf("paquet musl : %v", reasonCodes(r))
	}
}

// Issue 41 : sans correctif, une faille que seule sa menace (KEV, EPSS) rend pertinente ne
// reste pas urgente sans fin ; un fait de la cible la garde.
func TestNoContext(t *testing.T) {
	in := Input{Ecosystem: "Debian:13", Package: "libfoo", Container: true, KEV: true, EPSSKnown: true, EPSS: 0.9, Published: time.Now().Add(-90 * 24 * time.Hour)}
	r := Assess(in)
	if r.Level != Relevant || !r.NoContext() || !has(r, "no_context") {
		t.Fatalf("%s %v", r.Level, reasonCodes(r))
	}
	for name, f := range map[string]func(*Input){
		"correctif publié": func(i *Input) { i.Fixed = "1.2" },
		"cible exposée":    func(i *Input) { i.Exposed = true },
		"service qui écoute (hôte)": func(i *Input) {
			i.Container, i.ServicesKnown, i.Listening = false, true, true
		},
		"noyau qui tourne": func(i *Input) { i.Container, i.Package = false, "linux" },
		"démon non relevé": func(i *Input) { i.Container, i.Package = false, "nginx" },
	} {
		c := in
		f(&c)
		if r := Assess(c); r.NoContext() || has(r, "no_context") {
			t.Errorf("%s : %v", name, reasonCodes(r))
		}
	}
	if r := Assess(Input{Ecosystem: "npm", Package: "x", Container: true}); r.NoContext() {
		t.Error("app_dependency seule")
	}
	if rs := Assess(in).Reasons; !strings.Contains(rs[len(rs)-1].Text, "haute, pas urgente") {
		t.Error("texte")
	}
}
