package intrusiontest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// upgrade simule une mise à jour ordinaire : le paquet livre une nouvelle version du fichier,
// que dpkg installe (fichier de configuration non modifié localement) et note dans sa base.
func upgrade(m *Machine, path, content string) {
	old := md5hex(m.Files[path])
	m.Files["/var/lib/dpkg/status"] = strings.Replace(m.Files["/var/lib/dpkg/status"], old, md5hex(content), 1)
	for p, s := range m.Files {
		if strings.HasPrefix(p, "/var/lib/dpkg/info/") {
			m.Files[p] = strings.ReplaceAll(s, old, md5hex(content))
		}
	}
	for p, s := range m.Files {
		if s == m.Files[path] && p != path && strings.HasPrefix(p, "/etc/systemd/system/") {
			m.Files[p] = content // l'alias activé suit l'unité
		}
	}
	m.Files[path] = content
}

// install simule « apt install pkg » : ses fichiers de configuration, tels qu'il les livre.
func install(m *Machine, pkg string, conf map[string]string) {
	var b strings.Builder
	fmt.Fprintf(&b, "Package: %s\nStatus: install ok installed\nArchitecture: amd64\nConffiles:\n", pkg)
	for p, c := range conf {
		m.Files[p] = c
		fmt.Fprintf(&b, " %s %s\n", p, md5hex(c))
	}
	m.Files["/var/lib/dpkg/status"] += b.String() + "\n"
}

func listenTCP(m *Machine, ip string, port int) {
	m.Files["/proc/net/tcp"] += fmt.Sprintf("  99: %s:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9999 1\n", procIP(ip), port)
}

func open(t *testing.T, st *store.Store, node string) map[string]store.IntrusionSignal {
	t.Helper()
	sigs, err := st.IntrusionSignals(context.Background(), node, false)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.IntrusionSignal{}
	for _, g := range sigs {
		if !g.Closed && g.Status == store.StatusOpen {
			out[g.Key] = g
		}
	}
	return out
}

// Après la validation : une mise à jour de paquets ordinaire ne produit aucun signal ; ce que
// l'utilisateur installe lui-même (paquet, clé SSH, tâche planifiée, compte, port) arrive en
// signal qui dit ce qui a changé, et « c'est moi » l'intègre à la référence d'un geste.
func TestAfterValidation(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	m := Ubuntu2404()
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	pass := func() {
		t.Helper()
		at = at.Add(24 * time.Hour)
		if err := Pass(ctx, st, "srv", m, at); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	if err := Validate(ctx, st, "srv", at); err != nil {
		t.Fatal(err)
	}
	pass()
	if o := open(t, st, "srv"); len(o) != 0 {
		t.Fatalf("machine inchangée : %v", o)
	}

	// apt upgrade : sudoers, une tâche de cron et le serveur SSH changent de version.
	upgrade(m, "/etc/sudoers", "# /etc/sudoers, nouvelle version du paquet sudo\n")
	upgrade(m, "/etc/cron.daily/apt-compat", "# apt-compat, nouvelle version\n")
	upgrade(m, "/usr/lib/systemd/system/ssh.service", strings.Replace(unitSSH, "-D $SSHD_OPTS", "-D -o UsePAM=yes $SSHD_OPTS", 1))
	pass()
	if o := open(t, st, "srv"); len(o) != 0 {
		for k, g := range o {
			t.Errorf("mise à jour ordinaire signalée : %s (%s → %s)", k, g.Before, g.After)
		}
	}
	pass()
	if o := open(t, st, "srv"); len(o) != 0 {
		t.Fatalf("la référence n'a pas suivi la mise à jour : %v", o)
	}

	// L'utilisateur installe certbot, ajoute sa clé, une tâche de sauvegarde, un compte bob
	// administrateur et un serveur web.
	install(m, "certbot", map[string]string{"/etc/cron.d/certbot": "0 */12 * * * root certbot -q renew\n"})
	laptop := PubKey(3, "moi@portable")
	m.Files["/home/ubuntu/.ssh/authorized_keys"] += laptop + "\n"
	m.Files["/etc/cron.d/sauvegarde"] = "0 3 * * * root /usr/local/bin/sauvegarde\n"
	m.Files["/etc/passwd"] += "bob:x:1001:1001:Bob:/home/bob:/bin/bash\n"
	m.Files["/etc/shadow"] += "bob:$y$j9T$x$y:20000:0:99999:7:::\n"
	m.Files["/etc/group"] = strings.Replace(m.Files["/etc/group"], "sudo:x:27:ubuntu", "sudo:x:27:ubuntu,bob", 1) + "bob:x:1001:\n"
	listenTCP(m, "0.0.0.0", 80)
	pass()
	o := open(t, st, "srv")
	want := map[string]string{ // clé → gravité
		"cron:/etc/cron.d/certbot":             "basse",
		"cron:/etc/cron.d/sauvegarde":          "moyenne",
		"key:ubuntu:" + KeyFingerprint(laptop): "haute",
		"user:bob":                             "haute",
		"group:sudo":                           "moyenne",
		"group:bob":                            "basse",
		"tcp:0.0.0.0:80":                       "moyenne",
	}
	for k, sev := range want {
		g, ok := o[k]
		switch {
		case !ok:
			t.Errorf("%s : pas de signal", k)
		case g.Severity != sev:
			t.Errorf("%s : gravité %s, voulue %s", k, g.Severity, sev)
		case g.Before == "" || g.After == "" || g.Before == g.After:
			t.Errorf("%s : ne dit pas ce qui a changé (%q → %q)", k, g.Before, g.After)
		}
	}
	if len(o) != len(want) {
		t.Errorf("%d signaux, %d voulus : %v", len(o), len(want), keysOf(o))
	}
	if g := o["cron:/etc/cron.d/certbot"]; !strings.Contains(g.After, "livré par le paquet certbot") {
		t.Errorf("certbot : %q", g.After)
	}
	if g := o["group:sudo"]; !strings.Contains(g.After, "bob") {
		t.Errorf("sudo : %q → %q", g.Before, g.After)
	}

	// « C'est moi », un signal après l'autre : ils entrent dans la référence, plus rien ensuite.
	for _, g := range o {
		if err := st.TriageIntrusion(ctx, g.ID, store.StatusAccepted, "c'est moi", at); err != nil {
			t.Fatal(err)
		}
	}
	pass()
	if o := open(t, st, "srv"); len(o) != 0 {
		t.Fatalf("après « c'est moi » : %v", keysOf(o))
	}
	nodes, _ := st.IntrusionNodes(ctx)
	if s := nodes[0].State(0, at); s != store.StateHealthy {
		t.Fatalf("état : %s", s)
	}
}

func keysOf(m map[string]store.IntrusionSignal) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
