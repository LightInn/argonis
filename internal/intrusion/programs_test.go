package intrusion_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/services"
)

// procMachine : une machine de test dont les processus des sockets se lisent (le /proc d'un
// hôte ou d'un conteneur Incus, vu par le collecteur).
type procMachine struct {
	*intrusiontest.Machine

	procs map[string][]services.PortProcess
	pkgs  map[string]string
}

func (m procMachine) PortProcesses(context.Context) (map[string][]services.PortProcess, bool) {
	return m.procs, m.procs != nil
}

func (m procMachine) ExePackages(context.Context, map[string]bool) (map[string]string, bool) {
	return m.pkgs, m.pkgs != nil
}

func portsOf(t *testing.T, r intrusion.Reader) map[string]intrusion.Observation {
	t.Helper()
	obs, err := intrusion.CheckPorts.Run(context.Background(), intrusion.NewEnv(r, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]intrusion.Observation{}
	for _, o := range obs {
		out[o.Key] = o
	}
	return out
}

// Chaque port nomme le programme qui l'écoute : service de la machine (unité, paquet), docker-proxy
// (le conteneur qui publie le port), processus d'un conteneur ou d'un pod, activation par socket,
// programme lancé à la main hors paquet. Le nom n'entre pas dans l'empreinte, et un nom choisi par
// qui lance le processus ne se fait pas passer pour une unité.
func TestPortPrograms(t *testing.T) {
	web1 := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	uid := "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
	m := procMachine{Machine: intrusiontest.CoolifyHost(), pkgs: map[string]string{
		"/usr/sbin/sshd": "openssh-server", "/usr/bin/docker-proxy": "docker-ce", "/usr/lib/systemd/systemd": "systemd",
	}}
	m.Files["/proc/net/tcp"] += "  99: 00000000:115C 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9999 1\n"
	m.Files["/proc/net/tcp"] += "  98: 00000000:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9998 1\n"
	m.Files["/var/lib/docker/containers/"+web1+"/config.v2.json"] = `{"Name":"/web1","Config":{"Image":"nginx:1.27"},"State":{"Running":true}}`
	m.Files["/var/lib/docker/containers/"+web1+"/hostconfig.json"] = `{"PortBindings":{}}`
	m.Files["/var/log/pods/default_api-7f9c_"+uid+"/api/0.log"] = ""
	sshd := services.PortProcess{Name: "sshd", Exe: "/usr/sbin/sshd", Unit: "ssh.service", Host: true}
	m.procs = map[string][]services.PortProcess{
		"0.0.0.0:22":        {sshd},
		"[::]:22":           {sshd},
		"0.0.0.0:5432":      {{Name: "docker-proxy", Exe: "/usr/bin/docker-proxy", Host: true}},
		"0.0.0.0:4444":      {{Name: "nc", Exe: "/tmp/.x/nc", Host: true}},
		"udp/0.0.0.0:443":   {{Name: "nginx", Exe: "/usr/sbin/nginx", Container: web1}},
		"0.0.0.0:6001":      {{Name: "node", Exe: "/usr/local/bin/node", Container: other, PodUID: uid}},
		"0.0.0.0:6002":      {{Name: "x, unité ssh.service", Exe: "/usr/bin/x", Host: true}},
		"0.0.0.0:8000":      {{Name: "java", Exe: "/opt/jdk/bin/java", Container: other}},
		"127.0.0.53:53":     {{Name: "systemd", Exe: "/usr/lib/systemd/systemd", Host: true}},
		"udp/10.0.0.5:68":   {{Name: "dhclient", Exe: "", Host: true}},
		"udp/127.0.0.53:53": nil,
		// Noms courts choisis par un compte : ni l'activation par socket ni docker-proxy.
		"0.0.0.0:80":  {{Name: "systemd", Exe: "/home/eve/.cache/x", Host: true}},
		"0.0.0.0:443": {{Name: "docker-proxy", Exe: "/home/eve/.cache/x", Host: true}},
		// Le vrai docker-proxy, mais pour un port qu'aucun conteneur ne publie.
		"0.0.0.0:9000": {{Name: "docker-proxy", Exe: "/usr/bin/docker-proxy", Host: true}},
		// Une unité utilisateur qui porte le nom de celle du système, d'un compte connu ou non.
		"0.0.0.0:8080": {{Name: "x", Exe: "/home/ubuntu/x", Host: true, Unit: "ssh.service", UserUID: "1000"}},
		"[::]:8080":    {{Name: "y", Exe: "/home/ubuntu/y", Host: true, Unit: "y.service", UserUID: "4321"}},
	}
	got := portsOf(t, m)
	for key, want := range map[string]string{
		"tcp:0.0.0.0:22":    "sshd, unité ssh.service, paquet openssh-server",
		"tcp:[::]:22":       "sshd, unité ssh.service, paquet openssh-server",
		"tcp:0.0.0.0:5432":  "docker-proxy, conteneur postgresql-x8k2 (image postgres:16-alpine)",
		"tcp:0.0.0.0:4444":  "nc, exécutable hors paquet : /tmp/.x/nc",
		"udp:0.0.0.0:443":   "nginx, conteneur web1 (image nginx:1.27)",
		"tcp:0.0.0.0:6001":  "node, pod default/api-7f9c",
		"tcp:0.0.0.0:6002":  "x? unité ssh.service, exécutable hors paquet : /usr/bin/x",
		"tcp:0.0.0.0:8000":  "java, conteneur cdcdcdcdcdcd",
		"tcp:127.0.0.53:53": "systemd, activation par socket",
		"udp:10.0.0.5:68":   "dhclient",
		"udp:127.0.0.53:53": "",
		"tcp:127.0.0.54:53": "",
		"tcp:0.0.0.0:80":    "systemd, exécutable hors paquet : /home/eve/.cache/x",
		"tcp:0.0.0.0:9000":  "docker-proxy, paquet docker-ce",
		"tcp:0.0.0.0:443":   "docker-proxy, exécutable hors paquet : /home/eve/.cache/x",
		"tcp:0.0.0.0:8080":  "x, service utilisateur de ubuntu : ssh.service, exécutable hors paquet : /home/ubuntu/x",
		"tcp:[::]:8080":     "y, service utilisateur de l'UID 4321 : y.service, exécutable hors paquet : /home/ubuntu/y",
	} {
		o, ok := got[key]
		if !ok {
			t.Errorf("%s absent", key)
			continue
		}
		if o.Program != want {
			t.Errorf("%s : %q, attendu %q", key, o.Program, want)
		}
		if o.Fingerprint != key {
			t.Errorf("%s : le programme est entré dans l'empreinte (%q)", key, o.Fingerprint)
		}
	}

	// Sans lecture des processus (machine virtuelle), rien n'est nommé.
	for key, o := range portsOf(t, intrusiontest.CoolifyHost()) {
		if o.Program != "" {
			t.Errorf("%s nommé sans /proc : %q", key, o.Program)
		}
	}
}

// Le remède d'un port dit comment arrêter le programme nommé ; sans programme, il garde ss.
func TestPortProgramRemedies(t *testing.T) {
	const check = "ports"
	for _, c := range []struct{ key, program, want string }{
		{"tcp:0.0.0.0:22", "sshd, unité ssh.service, paquet openssh-server", "arrêtez sshd et désactivez son unité (systemctl disable --now ssh.service)"},
		{"tcp:0.0.0.0:5432", "docker-proxy, conteneur postgresql-x8k2 (image postgres:16-alpine)", "arrêtez le conteneur postgresql-x8k2 (docker stop postgresql-x8k2)"},
		{"tcp:0.0.0.0:6001", "node, pod default/api-7f9c", "retirez ce qui lance le pod default/api-7f9c (kubectl -n default describe pod api-7f9c dit qui le contrôle)"},
		{"tcp:127.0.0.53:53", "systemd, activation par socket", "arrêtez l'unité socket qui l'ouvre (systemctl list-sockets la nomme), puis désactivez-la"},
		{"tcp:0.0.0.0:4444", "nc, exécutable hors paquet : /tmp/.x/nc", `arrêtez nc (ss -lntup "sport = :4444" donne son PID)`},
		{"tcp:0.0.0.0:6002", "x? unité ssh.service, exécutable hors paquet : /usr/bin/x", `arrêtez x? unité ssh.service (ss -lntup "sport = :6002" donne son PID)`},
		{"tcp:0.0.0.0:21027", "", `trouvez le programme qui écoute (ss -lntup "sport = :21027") et arrêtez-le`},
		// L'unité d'un compte : la commande vise la sienne, jamais celle du système du même nom.
		{
			"tcp:0.0.0.0:8080", "x, service utilisateur de ubuntu : ssh.service, exécutable hors paquet : /home/ubuntu/x",
			"arrêtez x et désactivez le service utilisateur ssh.service de ubuntu (systemctl --user -M ubuntu@ disable --now ssh.service), pas l'unité du système qui porte ce nom",
		},
		{"tcp:[::]:8080", "y, service utilisateur de l'UID 4321 : y.service, exécutable hors paquet : /home/ubuntu/y", `arrêtez y (ss -lntup "sport = :8080" donne son PID)`},
		{"tcp:0.0.0.0:22", "getty, unité getty@tty1.service", "arrêtez getty et désactivez son unité (systemctl disable --now getty@tty1.service)"},
		// Un modèle sans instance ne se vise pas : pas de commande systemctl.
		{"tcp:0.0.0.0:23", "getty, unité getty@.service", `arrêtez getty (ss -lntup "sport = :23" donne son PID)`},
		// L'ancien texte d'une unité utilisateur ne donne jamais de commande sur une unité.
		{"tcp:0.0.0.0:24", "x, unité utilisateur ssh.service de ubuntu", "arrêtez x et désactivez son unité (systemctl disable --now <unité exacte>)"},
	} {
		if got := intrusion.IfNotMine(check, c.key, "", c.program); got != c.want {
			t.Errorf("%s : %q", c.key, got)
		}
	}
	steps := intrusion.On("incus exec web1").NotMe(check, "tcp:0.0.0.0:22", "", "", "sshd, unité ssh.service", "added", time.Now())
	if want := "Arrêtez sshd et désactivez son unité (incus exec web1 -- sh -c 'systemctl disable --now ssh.service'), et bloquez le port 22 au pare-feu le temps de comprendre."; steps[0] != want {
		t.Errorf("ce n'est pas moi : %q", steps[0])
	}
	if got := intrusion.Undo(check, "tcp:0.0.0.0:21027", "", "", "", "added"); !strings.HasPrefix(got, "Trouvez le programme qui écoute") {
		t.Errorf("sans programme : %q", got)
	}
	// Un nom de conteneur qu'un shell interpréterait n'est pas écrit tel quel.
	if got := intrusion.IfNotMine(check, "tcp:0.0.0.0:80", "", "nginx, conteneur $(id) (image x)"); !strings.Contains(got, "docker stop <conteneur exact>") {
		t.Errorf("nom à interpréter : %q", got)
	}
}
