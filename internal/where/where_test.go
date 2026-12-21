package where

import (
	"errors"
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
