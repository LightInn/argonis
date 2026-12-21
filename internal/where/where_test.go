package where

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// L'endroit se décide une fois, d'après ce que l'environnement montre : un pod par la variable que
// Kubernetes pose, son espace de noms par le compte de service, sa release par le nom du pod.
func TestDetect(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	none := func(string) bool { return false }
	ns := func(string) string { return "equipe-plateforme\n" }
	host := func(h string) func() (string, error) { return func() (string, error) { return h, nil } }
	if p := detect(env(nil), none, ns, host("srv1")); p.Kind != Host {
		t.Errorf("machine : %+v", p)
	}
	if p := detect(env(nil), func(f string) bool { return f == "/.dockerenv" }, ns, host("3f2a")); p.Kind != Container {
		t.Errorf("conteneur : %+v", p)
	}
	pod := env(map[string]string{"KUBERNETES_SERVICE_HOST": "10.43.0.1"})
	if p := detect(pod, none, ns, host("argonis-prod-6d4f8b7c9-x2kqz")); p != (Place{Kind: Pod, Namespace: "equipe-plateforme", Release: "argonis-prod"}) {
		t.Errorf("pod : %+v", p)
	}
	// Ce qui ne se lit pas : les noms du chart par défaut, jamais une valeur que le shell lirait.
	if p := detect(pod, none, func(string) string { return "x;id" }, func() (string, error) { return "", errors.New("non") }); p.Namespace != "argonis" || p.Release != "argonis" {
		t.Errorf("pod sans indices : %+v", p)
	}
	if p := detect(pod, none, ns, host("argonis")); p.Release != "argonis" {
		t.Errorf("nom de pod sans hachage : %+v", p)
	}
}

// Chaque conseil se dit selon l'endroit : sudo sur une machine, kubectl et helm dans un pod.
func TestCommands(t *testing.T) {
	h, p := Place{}, Place{Kind: Pod, Namespace: "argonis", Release: "argonis"}
	for _, c := range []struct{ got, want string }{
		{h.Argonis("passkey add"), "sudo argonis passkey add"},
		{p.Argonis("passkey add --lecture --dossier paiement"), "kubectl -n argonis exec deploy/argonis -c web -- argonis passkey add --lecture --dossier paiement"},
		{h.Restart(), "sudo argonis restart"},
		{p.Restart(), "kubectl -n argonis rollout restart deploy/argonis"},
		{p.Upgrade("v0.20.0"), "helm upgrade argonis " + Chart + " -n argonis --reuse-values --version 0.20.0"},
		{p.Upgrade("v0.20.0;id"), "helm upgrade argonis " + Chart + " -n argonis --reuse-values"},
		{h.Upgrade("v0.20.0"), "sudo argonis update"},
		{p.Logs(), "kubectl -n argonis logs deploy/argonis -c collector"},
	} {
		if c.got != c.want {
			t.Errorf("%q, attendu %q", c.got, c.want)
		}
	}
}

// Un message écrit pour une machine se traduit, et se rend tel quel sur une machine.
func TestSay(t *testing.T) {
	const msg = "Code invalide. Émettez-en un sur le serveur : sudo argonis passkey add (journal : journalctl -u argonis-web, tunnel SSH)"
	if got := (Place{}).Say(msg); got != msg {
		t.Errorf("machine : %q", got)
	}
	got := Place{Kind: Pod, Namespace: "argonis", Release: "argonis"}.Say(msg)
	for _, bad := range []string{"sudo", "journalctl", "sur le serveur", "tunnel SSH"} {
		if strings.Contains(got, bad) {
			t.Errorf("pod : %q garde %q", got, bad)
		}
	}
	if !strings.Contains(got, "kubectl -n argonis exec deploy/argonis -c web -- argonis passkey add") {
		t.Errorf("pod : %q", got)
	}
}

// La commande de l'Ingress, collée dans sh, bash, zsh ou fish, donne à helm exactement ces
// arguments : ni motif de fichiers (zsh refuse « [0] » sans correspondance), ni barre oblique
// perdue (helm imbriquerait l'annotation).
func TestIngressUpgradeInEveryShell(t *testing.T) {
	p := Place{Kind: Pod, Namespace: "plateforme", Release: "argonis-prod"}
	cmd := p.IngressUpgrade("argonis.exemple.org") + " " + CertManagerIssuer
	want := []string{
		"upgrade", "argonis-prod", Chart, "-n", "plateforme", "--reuse-values",
		"--set", "ingress.enabled=true", "--set", "ingress.host=argonis.exemple.org",
		"--set", "ingress.tls[0].hosts[0]=argonis.exemple.org", "--set", "ingress.tls[0].secretName=argonis-prod-tls",
		"--set", `ingress.annotations.cert-manager\.io/cluster-issuer=letsencrypt`,
	}
	bin, dir := t.TempDir(), t.TempDir()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("pas de sh")
	}
	stub := "#!" + sh + "\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done\n"
	if err := os.WriteFile(filepath.Join(bin, "helm"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, s := range [][]string{{"sh", "-c"}, {"bash", "-c"}, {"zsh", "-f", "-c"}, {"fish", "--no-config", "-c"}} {
		path, err := exec.LookPath(s[0])
		if err != nil {
			continue
		}
		ran++
		c := exec.CommandContext(t.Context(), path, append(s[1:], cmd)...)
		c.Dir, c.Env = dir, []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + dir}
		out, err := c.CombinedOutput()
		if err != nil {
			t.Errorf("%s : %v %s", s[0], err, out)
			continue
		}
		if got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n"); !slices.Equal(got, want) {
			t.Errorf("%s : arguments %q", s[0], got)
		}
	}
	if ran == 0 {
		t.Skip("aucun shell")
	}
	if got := p.IngressUpgrade("x';id;#"); strings.Contains(got, "id;") || !strings.Contains(got, "ingress.host=<domaine>") {
		t.Errorf("domaine à protéger : %q", got)
	}
}

// Le chart peut dire la release et l'espace de noms (Downward API) : ils l'emportent sur le
// nom du pod, que Kubernetes tronque pour une longue release.
func TestDetectFromChartEnv(t *testing.T) {
	env := map[string]string{"KUBERNETES_SERVICE_HOST": "10.43.0.1", "ARGONIS_HELM_RELEASE": "argonis-une-tres-longue-release-de-production-europe", "ARGONIS_POD_NAMESPACE": "plateforme"}
	p := detect(func(k string) string { return env[k] }, func(string) bool { return false }, func(string) string { return "" },
		func() (string, error) { return "argonis-une-tres-longue-release-de-production-6d4f8b7c9-x2kqz", nil })
	if p.Release != env["ARGONIS_HELM_RELEASE"] || p.Namespace != "plateforme" {
		t.Errorf("%+v", p)
	}
}
