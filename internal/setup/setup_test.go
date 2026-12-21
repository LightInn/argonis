package setup

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/link"
)

type fakeSys struct {
	Sys

	cmds  []string
	users map[string]bool
}

func newFake(t *testing.T) *fakeSys {
	t.Helper()
	f := &fakeSys{users: map[string]bool{}}
	f.Sys = Sys{
		Root: t.TempDir(),
		Out:  io.Discard,
		Run: func(_ context.Context, name string, args ...string) error {
			f.cmds = append(f.cmds, strings.TrimSpace(name+" "+strings.Join(args, " ")))
			switch name {
			case "id":
				if !f.users[args[0]] {
					return errors.New("no such user")
				}
			case "useradd":
				f.users[args[len(args)-1]] = true
			}
			return nil
		},
	}
	return f
}

func (f *fakeSys) env(t *testing.T, name string) map[string]string {
	t.Helper()
	return ReadEnv(filepath.Join(f.Root, "etc/argonis", name))
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode()
}

func TestSetEnv(t *testing.T) {
	in := "# commentaire\nA=1\n#B=exemple\n"
	cases := []struct{ key, val, want string }{
		{"A", "2", "# commentaire\nA=2\n#B=exemple\n"},
		{"B", "x", "# commentaire\nA=1\nB=x\n"},
		{"B", "", in}, // ligne commentée laissée telle quelle
		{"A", "", "# commentaire\nA=\n#B=exemple\n"},
		{"C", "3", in + "C=3\n"},
	}
	for _, c := range cases {
		if got := SetEnv(in, c.key, c.val); got != c.want {
			t.Errorf("SetEnv(%s=%s) = %q, attendu %q", c.key, c.val, got, c.want)
		}
	}
}

func primaryPlan() Plan {
	return Plan{
		Role: Primary, NodeName: "vps1", Docker: "true",
		CoolifyURL: "http://127.0.0.1:8000/", CoolifyToken: "1|secret",
		Listen: "0.0.0.0:8484", Password: "motdepasse-solide",
		Address: "203.0.113.7", Ingest: true, API: true,
	}
}

func TestApplyPrimary(t *testing.T) {
	f := newFake(t)
	if err := Apply(context.Background(), f.Sys, primaryPlan()); err != nil {
		t.Fatal(err)
	}
	a := f.env(t, "argonis.env")
	want := map[string]string{
		"ARGONIS_NODE_NAME":     "vps1",
		"ARGONIS_LISTEN":        "0.0.0.0:8484",
		"ARGONIS_INGEST_LISTEN": "0.0.0.0:8485",
		"ARGONIS_PUBLIC_URL":    "https://203.0.113.7:8485",
		"ARGONIS_API_LISTEN":    "0.0.0.0:8486",
		"ARGONIS_API_URL":       "https://203.0.113.7:8486",
		"ARGONIS_DB":            "/var/lib/argonis/argonis.db", // valeur du modèle conservée
	}
	for k, v := range want {
		if a[k] != v {
			t.Errorf("argonis.env %s = %q, attendu %q", k, a[k], v)
		}
	}
	c := f.env(t, "collector.env")
	if c["ARGONIS_COOLIFY_URL"] != "http://127.0.0.1:8000" || c["ARGONIS_COOLIFY_TOKEN"] != "1|secret" {
		t.Errorf("collector.env = %v", c)
	}
	if f.env(t, "web.env")["ARGONIS_PASSWORD"] != "motdepasse-solide" {
		t.Error("mot de passe absent de web.env")
	}
	for name, m := range map[string]os.FileMode{"collector.env": 0o600, "web.env": 0o640, "argonis.env": 0o644} {
		if got := mode(t, filepath.Join(f.Root, "etc/argonis", name)).Perm(); got != m {
			t.Errorf("%s en %o, attendu %o", name, got, m)
		}
	}
	if m := mode(t, filepath.Join(f.Root, "var/lib/argonis")); m&os.ModeSetgid == 0 || m.Perm() != 0o770 {
		t.Errorf("/var/lib/argonis en %v", m)
	}
	for _, u := range []string{"argonis-collector.service", "argonis-web.service"} {
		if _, err := os.Stat(filepath.Join(f.Root, "etc/systemd/system", u)); err != nil {
			t.Error(err)
		}
	}
	joined := strings.Join(f.cmds, "\n")
	for _, c := range []string{
		"useradd", "systemctl daemon-reload", "systemctl enable --quiet argonis-collector.service argonis-web.service",
		"systemctl restart argonis-collector.service", "systemctl restart argonis-web.service",
	} {
		if !strings.Contains(joined, c) {
			t.Errorf("commande %q absente :\n%s", c, joined)
		}
	}

	// Reconfiguration : sauvegarde .bak ; mise à jour (Keep) : fichiers intacts, pas de 2e useradd.
	p := primaryPlan()
	p.Listen, p.Password, p.Ingest, p.API = "127.0.0.1:8484", "", false, false
	if err := Apply(context.Background(), f.Sys, p); err != nil {
		t.Fatal(err)
	}
	if f.env(t, "argonis.env")["ARGONIS_INGEST_LISTEN"] != "" || f.env(t, "argonis.env.bak")["ARGONIS_INGEST_LISTEN"] == "" {
		t.Error("reconfiguration : ARGONIS_INGEST_LISTEN non retiré ou .bak absent")
	}
	f.cmds = nil
	if err := Apply(context.Background(), f.Sys, Plan{Role: Primary, Keep: true}); err != nil {
		t.Fatal(err)
	}
	if f.env(t, "argonis.env")["ARGONIS_NODE_NAME"] != "vps1" {
		t.Error("Keep a modifié la configuration")
	}
	if strings.Contains(strings.Join(f.cmds, "\n"), "useradd") {
		t.Error("useradd relancé alors que l'utilisateur existe")
	}
}

func TestApplySecondary(t *testing.T) {
	f := newFake(t)
	tok := link.Token{Pin: strings.Repeat("ab", 32), Secret: "s3cr3t", URL: "https://vps1.exemple.org:8485"}.String()
	var gotURL, gotName string
	f.Join = func(_ context.Context, url, _, name, _, conf string) error {
		gotURL, gotName = url, name
		return os.WriteFile(conf, []byte("ARGONIS_PRIMARY_URL="+url+"\n"), 0o600)
	}
	// Une machine qui était principal passe en secondaire : les services du principal sont retirés.
	unitDir := filepath.Join(f.Root, "etc/systemd/system")
	_ = os.MkdirAll(unitDir, 0o755)
	_ = os.WriteFile(filepath.Join(unitDir, "argonis-web.service"), []byte("x"), 0o644)

	p := Plan{Role: Secondary, NodeName: "vps2", Docker: "auto", JoinToken: tok}
	if err := Apply(context.Background(), f.Sys, p); err != nil {
		t.Fatal(err)
	}
	if gotURL != "https://vps1.exemple.org:8485" || gotName != "vps2" {
		t.Errorf("join(%q, %q)", gotURL, gotName)
	}
	if _, err := os.Stat(filepath.Join(unitDir, "argonis-web.service")); err == nil {
		t.Error("argonis-web.service toujours présent")
	}
	if _, err := os.Stat(filepath.Join(unitDir, "argonis-secondary.service")); err != nil {
		t.Error(err)
	}
	if m := mode(t, filepath.Join(f.Root, "var/lib/argonis")).Perm(); m != 0o700 {
		t.Errorf("/var/lib/argonis en %o sur un secondaire", m)
	}
	if !strings.Contains(strings.Join(f.cmds, "\n"), "systemctl disable --now --quiet argonis-web.service") {
		t.Errorf("argonis-web non désactivé : %v", f.cmds)
	}

	// Jeton sans adresse : erreur claire tant que --join n'est pas donné.
	old := link.Token{Pin: strings.Repeat("ab", 32), Secret: "s3cr3t"}.String()
	err := Apply(context.Background(), f.Sys, Plan{Role: Secondary, NodeName: "vps2", JoinToken: old})
	if err == nil || !strings.Contains(err.Error(), "--join") {
		t.Errorf("jeton sans adresse : %v", err)
	}
}

func TestValidate(t *testing.T) {
	bad := []Plan{
		{Role: "autre"},
		{Role: Primary, NodeName: "a b", Listen: "127.0.0.1:8484"},
		{Role: Primary, NodeName: "vps1", Listen: "0.0.0.0:8484"},                           // réseau sans mot de passe
		{Role: Primary, NodeName: "vps1", Listen: "127.0.0.1:8484", Ingest: true},           // sans adresse
		{Role: Primary, NodeName: "vps1", Listen: "127.0.0.1:8484", CoolifyURL: "http://x"}, // sans jeton
		{Role: Primary, NodeName: "vps1", Listen: "127.0.0.1:8484", CoolifyURL: "x", CoolifyToken: "t"},
		{Role: Primary, NodeName: "vps1", Listen: "127.0.0.1:8484", CoolifyURL: "http://x", CoolifyToken: "a\nB=1"},
		{Role: Secondary, NodeName: "vps2"},
	}
	for i, p := range bad {
		if p.Validate() == nil {
			t.Errorf("plan %d accepté : %+v", i, p)
		}
	}
	if err := (Plan{Role: Primary, NodeName: "vps1", Listen: "127.0.0.1:8484"}).Validate(); err != nil {
		t.Error(err)
	}
}

func TestCoolifyURL(t *testing.T) {
	cs := []docker.Container{
		{Name: "coolify-db", State: "running"},
		{Name: "coolify", State: "running", PublicPorts: []string{"0.0.0.0:9000->8080/tcp", "[::]:9000->8080/tcp"}},
	}
	if got := CoolifyURL(cs); got != "http://127.0.0.1:9000" {
		t.Errorf("CoolifyURL = %q", got)
	}
	if got := CoolifyURL(cs[:1]); got != "" {
		t.Errorf("sans conteneur coolify : %q", got)
	}
}

func TestCheckCoolify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/version" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer bon" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("4.0.0"))
	}))
	defer srv.Close()
	if err := CheckCoolify(context.Background(), srv.URL+"/", "bon"); err != nil {
		t.Error(err)
	}
	if err := CheckCoolify(context.Background(), srv.URL, "mauvais"); err == nil || !strings.Contains(err.Error(), "refusé") {
		t.Errorf("mauvais jeton : %v", err)
	}
}

func TestDetectExisting(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc/argonis"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/argonis/argonis.env"), []byte("ARGONIS_NODE_NAME=vps1\n#ARGONIS_API_URL=x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "etc/systemd/system/argonis-collector.service"), nil, 0o644)
	d := Detect(context.Background(), root)
	if d.Existing != Primary || d.Current["ARGONIS_NODE_NAME"] != "vps1" || d.Current["ARGONIS_API_URL"] != "" {
		t.Errorf("Detect = %+v", d)
	}
	p := Defaults(d, Primary)
	if p.NodeName != "vps1" || p.Listen != "127.0.0.1:8484" {
		t.Errorf("Defaults = %+v", p)
	}
}

func TestTokenURL(t *testing.T) {
	tok := link.Token{Pin: strings.Repeat("cd", 32), Secret: "abc", URL: "https://[2001:db8::1]:8485"}
	got, err := link.ParseToken(tok.String())
	if err != nil || got != tok {
		t.Fatalf("aller-retour : %+v, %v", got, err)
	}
	if TokenURL(tok.String()) != tok.URL {
		t.Error("TokenURL")
	}
	if (Plan{Address: "2001:db8::1"}).PublicURL() != "https://[2001:db8::1]:8485" {
		t.Error("IPv6 mal entourée de crochets")
	}
}

// Derrière un proxy HTTPS, le dashboard n'écoute qu'en local (Caddy) ou sur l'adresse de
// l'hôte dans Docker (Coolify), avec son domaine ; l'installation écrit les deux réglages.
func TestProxyAccess(t *testing.T) {
	p := Plan{Role: Primary, NodeName: "vps1"}
	proxyPlan(&p, " https://argonis.exemple.fr/ ", false)
	if p.Listen != "127.0.0.1:8484" || p.DashboardURL != "https://argonis.exemple.fr" || p.Trusted != "" {
		t.Fatalf("Caddy : %+v", p)
	}
	proxyPlan(&p, "argonis.exemple.fr", true)
	if p.Listen != "172.17.0.1:8484" || p.Trusted != "172.16.0.0/12" {
		t.Fatalf("Coolify : %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Coolify sans mot de passe (fermé jusqu'à la première passkey) : %v", err)
	}
	if s := Summary(p, Detected{}); !strings.Contains(s, "https://argonis.exemple.fr (proxy HTTPS") {
		t.Errorf("récapitulatif : %s", s)
	}
	f := newFake(t)
	if err := Apply(context.Background(), f.Sys, p); err != nil {
		t.Fatal(err)
	}
	if v := f.env(t, "collector.env")["ARGONIS_DASHBOARD_URL"]; v != "https://argonis.exemple.fr" {
		t.Errorf("ARGONIS_DASHBOARD_URL = %q", v)
	}
	if v := f.env(t, "web.env")["ARGONIS_TRUSTED_PROXIES"]; v != "172.16.0.0/12" {
		t.Errorf("ARGONIS_TRUSTED_PROXIES = %q", v)
	}
	// Une écoute réseau quelconque exige toujours un mot de passe.
	if err := (Plan{Role: Primary, NodeName: "vps1", Listen: "172.17.0.1:8484"}).Validate(); err == nil {
		t.Error("écoute Docker sans domaine ni mot de passe acceptée")
	}
}

// L'accès proposé par défaut : local sur une installation neuve, sinon celui en place.
func TestCurrentAccess(t *testing.T) {
	for _, c := range []struct {
		cur  map[string]string
		want string
	}{
		{map[string]string{}, accessLocal},
		{map[string]string{"ARGONIS_LISTEN": "127.0.0.1:8484"}, accessLocal},
		{map[string]string{"ARGONIS_LISTEN": "0.0.0.0:8484"}, accessNetwork},
		{map[string]string{"ARGONIS_LISTEN": "127.0.0.1:8484", "ARGONIS_DASHBOARD_URL": "https://a.exemple.fr"}, accessProxy},
		{map[string]string{"ARGONIS_LISTEN": "172.17.0.1:8484", "ARGONIS_DASHBOARD_URL": "https://a.exemple.fr"}, accessProxy},
		{map[string]string{"ARGONIS_LISTEN": "0.0.0.0:8484", "ARGONIS_DASHBOARD_URL": "https://a.exemple.fr"}, accessNetwork},
	} {
		if got := currentAccess(c.cur); got != c.want {
			t.Errorf("%v : %s, attendu %s", c.cur, got, c.want)
		}
	}
	for _, bad := range []string{"", "203.0.113.7", "localhost", "https://a.fr/x", "a.fr:443"} {
		if validDomain(bad) == nil {
			t.Errorf("domaine %q accepté", bad)
		}
	}
	if err := validDomain("https://argonis.exemple.fr/"); err != nil {
		t.Error(err)
	}
}

// Tour 7 : un ARGONIS_DOCKER=false déjà posé (assistant plus ancien, machine encore sans Docker)
// ne change pas sans réponse. Repassé en auto en gardant la configuration, seule sa ligne est
// réécrite, sans copie .bak ni autre changement ; une installation neuve écrit auto.
func TestKeepRewritesDockerOnly(t *testing.T) {
	f := newFake(t)
	p := primaryPlan()
	p.Docker = "false"
	if err := Apply(context.Background(), f.Sys, p); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(f.Root, "etc/argonis", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := map[string]string{}
	for _, n := range []string{"argonis.env", "collector.env", "web.env"} {
		before[n] = read(n)
	}
	keep := Plan{Role: Primary, Keep: true, Docker: "false", DockerSet: true} // « non » : rien ne change
	if err := Apply(context.Background(), f.Sys, keep); err != nil {
		t.Fatal(err)
	}
	for n, b := range before {
		if read(n) != b {
			t.Errorf("%s changé par « non »", n)
		}
	}
	keep.Docker = "auto"
	if err := Apply(context.Background(), f.Sys, keep); err != nil {
		t.Fatal(err)
	}
	for n, b := range before {
		want := strings.ReplaceAll(b, "ARGONIS_DOCKER=false", "ARGONIS_DOCKER=auto")
		if got := read(n); got != want {
			t.Errorf("%s : seule la ligne ARGONIS_DOCKER devait changer :\n%s", n, got)
		}
		if _, err := os.Stat(filepath.Join(f.Root, "etc/argonis", n+".bak")); err == nil {
			t.Errorf("%s.bak écrit pour une seule ligne", n)
		}
	}
	if got := mode(t, filepath.Join(f.Root, "etc/argonis/collector.env")).Perm(); got != 0o600 {
		t.Errorf("collector.env en %o après réécriture", got)
	}

	if m := DockerMode(nil); m != "auto" {
		t.Errorf("installation neuve : ARGONIS_DOCKER=%s", m)
	}
	for v, want := range map[string]string{"false": "false", "0": "false", "FALSE": "false", "1": "true", "True": "true", "auto": "auto"} {
		if m := DockerMode(map[string]string{"ARGONIS_DOCKER": v}); m != want {
			t.Errorf("ARGONIS_DOCKER=%s en place : %s, attendu %s", v, m, want)
		}
	}
	d := Detected{Docker: true, Containers: 21}
	if s := Summary(Plan{Role: Primary, NodeName: "vps1", Docker: "false"}, d); !strings.Contains(s, "non lu (ARGONIS_DOCKER=false)") {
		t.Errorf("récapitulatif, Docker coupé :\n%s", s)
	}
	if s := Summary(Plan{Role: Primary, NodeName: "vps1", Docker: "auto"}, Detected{}); !strings.Contains(s, "lu dès qu'il sera installé") {
		t.Errorf("récapitulatif, Docker absent :\n%s", s)
	}
}
