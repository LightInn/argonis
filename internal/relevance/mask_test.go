package relevance

import (
	"slices"
	"strings"
	"testing"
)

// fake : une valeur fictive, à part pour ne pas alerter les détecteurs de secrets.
const fake = "abc123"

func TestMaskText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"API_TOKEN=abc123 vite --host", "API_TOKEN=*** vite --host"},
		{`DB_PASSWORD="un deux" node server.js`, "DB_PASSWORD=*** node server.js"},
		{"APP_KEY=abc;npm run start&&vite", "APP_KEY=***;npm run start&&vite"},
		{"API_KEY_OPENAI=abc PRIVATE_KEY_B64=def node a.js", "API_KEY_OPENAI=*** PRIVATE_KEY_B64=*** node a.js"},
		{"redis-server --requirepass " + fake + " --maxmemory 64mb", "redis-server --requirepass *** --maxmemory 64mb"},
		{`echo "TOKEN=abc" > f && apt-get install "perl"`, `echo "TOKEN=***" > f && apt-get install "perl"`},
		{"npm config set //registre.exemple.fr/:_authToken=abc", "npm config set //registre.exemple.fr/:_authToken=***"},
		{"worker --db postgres://app:" + fake + "@db:5432/app", "worker --db postgres://***@db:5432/app"},
		{"git clone https://abc123@git.exemple.fr/a/b", "git clone https://***@git.exemple.fr/a/b"},
		{"TOKEN='abc", "TOKEN=***"}, // script coupé avant son guillemet fermant
		// Rien à masquer.
		{"TOKEN=$(cat /run/secrets/jeton) node server.js", "TOKEN=$(cat /run/secrets/jeton) node server.js"},
		{"NODE_ENV=development AUTH_MODE=dev vite --host 0.0.0.0", "NODE_ENV=development AUTH_MODE=dev vite --host 0.0.0.0"},
		{"KEYCLOAK_VERSION=26 npm run auth:dev", "KEYCLOAK_VERSION=26 npm run auth:dev"},
		{"apt-get install --allow-unauthenticated perl", "apt-get install --allow-unauthenticated perl"},
		{"apt-get install python3-token perl", "apt-get install python3-token perl"},
	} {
		if got := MaskText(c.in); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.in, got, c.want)
		}
	}
}

func TestMaskArgs(t *testing.T) {
	for _, c := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{}, []string{}},
		{[]string{"redis-server", "--requirepass", "a&b c", "--port", "6379"}, []string{"redis-server", "--requirepass", "***", "--port", "6379"}},
		{[]string{"redis-server", "--requirepass=a&b c", "--port=6379"}, []string{"redis-server", "--requirepass=***", "--port=6379"}},
		{[]string{"env", "API_TOKEN=a;b", "next", "start"}, []string{"env", "API_TOKEN=***", "next", "start"}},
		{[]string{"sh", "-c", "API_TOKEN=abc npm run start"}, []string{"sh", "-c", "API_TOKEN=*** npm run start"}},
		{[]string{"mongod", "--no-password", "--port", "1"}, []string{"mongod", "--no-password", "--port", "1"}},
		{[]string{"traefik", "--api.insecure=true"}, []string{"traefik", "--api.insecure=true"}},
	} {
		before := slices.Clone(c.in)
		got := MaskArgs(c.in)
		if !slices.Equal(got, c.want) || (got == nil) != (c.want == nil) {
			t.Errorf("%q : %q, attendu %q", c.in, got, c.want)
		}
		if !slices.Equal(c.in, before) {
			t.Errorf("arguments d'origine modifiés : %q", c.in)
		}
	}
}

// Le serveur de développement est reconnu comme avant, sans le jeton posé devant.
func TestMaskKeepsStartCommand(t *testing.T) {
	scripts := map[string]string{"dev": MaskText("API_TOKEN=abc123 vite --host")}
	got := StartCommand(nil, MaskArgs([]string{"npm", "run", "dev"}), nil, nil, scripts)
	if got != "npm run dev → API_TOKEN=*** vite --host" {
		t.Errorf("commande dépliée : %q", got)
	}
	if _, ok := devServers[vite].launchedBy(got); !ok {
		t.Errorf("serveur de développement non reconnu : %q", got)
	}
}

func TestLayerCommand(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{
			"ARG devant l'installation", "RUN |2 JETON=abc 123 VERSION=1 /bin/sh -c apt-get update  && apt-get install -y perl # buildkit",
			"/bin/sh -c apt-get update && apt-get install -y perl # buildkit",
		},
		{"ARG, sans shell", "RUN |1 JETON=abc 123 apt-get install -y perl # buildkit", "apt-get install -y perl # buildkit"},
		{"pacman -S", "RUN |1 JETON=abc /bin/sh -c pacman -Sy --noconfirm perl # buildkit", "/bin/sh -c pacman -Sy --noconfirm perl # buildkit"},
		{"secret dans la commande", "/bin/sh -c curl https://u:abc@depot.exemple.fr/k && apk add perl", "/bin/sh -c curl https://***@depot.exemple.fr/k && apk add perl"},
		{"paquets nommés avant l'installation", "/bin/sh -c deps='perl wget'; apt-get install -y $deps", "/bin/sh -c deps='perl wget'; apt-get install -y $deps"},
		{"aucun paquet système", "RUN |1 JETON=abc /bin/sh -c npm ci # buildkit", ""},
		{"vide", "", ""},
	} {
		got := LayerCommand(c.in)
		if got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
		if got != "" && !explicitInstall(got, "perl") {
			t.Errorf("%s : installation de perl non reconnue dans %q", c.name, got)
		}
	}
	// Des ARG longs ne poussent plus l'installation au-delà de la coupe.
	long := LayerCommand("RUN |1 NOTES=" + strings.Repeat("x", 500) + " /bin/sh -c apt-get install -y perl " + strings.Repeat("y", 500))
	if len(long) != maxLayerCmd || !explicitInstall(long, "perl") {
		t.Errorf("commande longue : %d caractères, %q", len(long), long)
	}
}
