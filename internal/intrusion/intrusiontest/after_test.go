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
	sigs, err := st.IntrusionSignals(context.Background(), store.WholeFleet, node, false)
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
		"cron:/etc/cron.d/sauvegarde":          "haute",
		"key:ubuntu:" + KeyFingerprint(laptop): "haute",
		"user:bob":                             "haute",
		"group:sudo":                           "haute",
		"group:bob":                            "basse",
		"tcp:0.0.0.0:80":                       "haute",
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
	nodes, _ := st.IntrusionNodes(ctx, store.WholeFleet)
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

// Non-régression (relecture 3) : un fichier forgé « à la manière » d'un outil connu, ajouté
// après validation, est grave (donc alerte au seuil par défaut), quel que soit son déguisement.
// Une reconnaissance par le contenu ne sert qu'à replier la référence initiale ; même une unité
// de k3s conforme en tout point, apparue après validation, reste grave.
func TestForgedAfterValidation(t *testing.T) {
	k3s := "[Unit]\nDescription=Lightweight Kubernetes\n[Service]\nType=notify\nEnvironment=LD_PRELOAD=/var/lib/.x.so\nExecStart=/usr/local/bin/k3s server\n[Install]\nWantedBy=multi-user.target\n"
	for _, p := range []struct {
		name    string
		machine func() *Machine
	}{{"debian13", Debian13}, {"ubuntu2404", Ubuntu2404}} {
		t.Run(p.name, func(t *testing.T) {
			st := storetest.Open(t)
			ctx := context.Background()
			m := p.machine()
			at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
			if err := Pass(ctx, st, "srv", m, at); err != nil {
				t.Fatal(err)
			}
			if err := Validate(ctx, st, "srv", at); err != nil {
				t.Fatal(err)
			}
			m.Files["/etc/sudoers.d/90-cloud-init-eve"] = "# Created by cloud-init v. 24.4-0ubuntu1~24.04.2 on Tue, 15 Dec 2026 10:00:00 +0000\n\n# User rules for eve\neve ALL=(ALL) NOPASSWD:ALL\n"
			m.Files["/etc/systemd/system/k3s.service"] = k3s
			m.Files["/etc/systemd/system/k3s-agent.service"] = unitK3s // la forme exacte du script
			m.Files["/etc/systemd/system/k3s.service.env"] = "K3S_TOKEN=x\nLD_PRELOAD=/var/lib/.x.so\n"
			if err := Pass(ctx, st, "srv", m, at.Add(24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			o := open(t, st, "srv")
			for _, k := range []string{"sudoers:/etc/sudoers.d/90-cloud-init-eve", "unit:k3s.service", "unit:k3s-agent.service", "unit:k3s.service.env"} {
				if g, ok := o[k]; !ok || g.Severity != "haute" {
					t.Errorf("%s : %+v (présent : %v), gravité haute attendue", k, g.Severity, ok)
				}
			}
		})
	}
}

// Non-régression (contre-relecture) : un contrôle qui se met à suivre un nouveau genre
// d'élément (le fichier d'environnement de k3s) ne le compte pas comme un écart à une référence
// validée qui ne pouvait pas le contenir : il va dans la liste à relire. Ce qui arrive en même
// temps et que la référence aurait pu contenir (une nouvelle unité) reste un écart.
func TestWidenedScopeGoesToReview(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	m := K3sNode()
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	if err := PassChecks(ctx, st, "k3s", m, at, ChecksBeforeUnitEnv()); err != nil {
		t.Fatal(err)
	}
	if err := Validate(ctx, st, "k3s", at); err != nil {
		t.Fatal(err)
	}
	// Mise à jour d'Argonis ; au même moment, une unité apparaît.
	m.Files["/etc/systemd/system/backup.service"] = "[Service]\nExecStart=/usr/local/bin/backup\n"
	at = at.Add(24 * time.Hour)
	if err := Pass(ctx, st, "k3s", m, at); err != nil {
		t.Fatal(err)
	}
	o := open(t, st, "k3s")
	if _, ok := o["unit:k3s.service.env"]; ok || len(o) != 1 || o["unit:backup.service"].Severity != "haute" {
		t.Fatalf("signaux après la mise à jour : %v", keysOf(o))
	}
	pend, err := st.PendingBaseline(ctx, "k3s")
	if err != nil {
		t.Fatal(err)
	}
	if len(pend) != 1 || pend[0].Key != "unit:k3s.service.env" || !pend[0].Expected || !strings.Contains(pend[0].Reason, "variables de k3s") {
		t.Fatalf("à relire : %+v", pend)
	}
	// Relu et validé : ensuite, la règle ordinaire.
	if err := Validate(ctx, st, "k3s", at); err != nil {
		t.Fatal(err)
	}
	m.Files["/etc/systemd/system/k3s.service.env"] += "LD_PRELOAD=/var/lib/.x.so\n"
	if err := Pass(ctx, st, "k3s", m, at.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if g, ok := open(t, st, "k3s")["unit:k3s.service.env"]; !ok || g.Change != "modified" || g.Severity != "haute" ||
		!strings.HasPrefix(g.Title, "Modifié : Environnement d'une unité : ") {
		t.Fatalf("LD_PRELOAD ajouté après validation : %+v", g)
	}
}

// Non-régression (contre-relecture, suite) : entre la mise à jour et la validation, la ligne à
// relire n'est pas réécrite en silence. Le contenu vu au premier passage lui sert de référence
// provisoire : un LD_PRELOAD ajouté avant la validation est un écart « haute ».
func TestWidenedScopeWatchedBeforeValidation(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	m := K3sNode()
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	if err := PassChecks(ctx, st, "k3s", m, at, ChecksBeforeUnitEnv()); err != nil {
		t.Fatal(err)
	}
	if err := Validate(ctx, st, "k3s", at); err != nil {
		t.Fatal(err)
	}
	for i, edit := range []func(){
		func() {}, // mise à jour d'Argonis : à relire, sans signal
		func() {
			m.Files["/etc/systemd/system/k3s.service.env"] += "LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libsystemd-helper.so\n"
		},
	} {
		edit()
		at = at.Add(24 * time.Hour)
		if err := Pass(ctx, st, "k3s", m, at); err != nil {
			t.Fatal(err)
		}
		g, ok := open(t, st, "k3s")["unit:k3s.service.env"]
		if i == 0 && ok {
			t.Fatalf("signal à la mise à jour : %+v", g)
		}
		if i == 1 && (!ok || g.Change != "modified" || g.Severity != "haute") {
			t.Fatalf("LD_PRELOAD avant la validation : %+v (présent : %v)", g, ok)
		}
	}
	if pend, _ := st.PendingBaseline(ctx, "k3s"); len(pend) != 1 || !pend[0].Expected {
		t.Fatalf("la ligne à relire garde le contenu du premier passage : %+v", pend)
	}
}

// Relecture : une ligne à relire dont l'élément disparaît avant la validation sort de la liste à
// relire (on ne fait pas valider ce qui n'existe plus), mais son « Disparu » reste ouvert
// passage après passage, et valider la machine ne le règle pas. Revenu, l'élément retourne
// dans la liste et le « Disparu » se ferme.
func TestWidenedScopeGoneLeavesReview(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	m := K3sNode()
	at := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	if err := PassChecks(ctx, st, "k3s", m, at, ChecksBeforeUnitEnv()); err != nil {
		t.Fatal(err)
	}
	if err := Validate(ctx, st, "k3s", at); err != nil {
		t.Fatal(err)
	}
	const env = "/etc/systemd/system/k3s.service.env"
	const key = "unit:k3s.service.env"
	content := m.Files[env]
	pass := func() {
		t.Helper()
		at = at.Add(24 * time.Hour)
		if err := Pass(ctx, st, "k3s", m, at); err != nil {
			t.Fatal(err)
		}
	}
	pending := func() []store.BaselineEntry {
		t.Helper()
		pend, err := st.PendingBaseline(ctx, "k3s")
		if err != nil {
			t.Fatal(err)
		}
		return pend
	}
	pass() // mise à jour d'Argonis : le fichier d'environnement est à relire
	if p := pending(); len(p) != 1 || p[0].Key != key {
		t.Fatalf("à relire : %+v", p)
	}
	delete(m.Files, env)
	for range 2 {
		pass()
		if g, ok := open(t, st, "k3s")[key]; !ok || g.Change != "removed" {
			t.Fatalf("disparu avant la validation : %+v (présent : %v)", g, ok)
		}
		if p := pending(); len(p) != 0 {
			t.Fatalf("un élément disparu reste à relire : %+v", p)
		}
	}
	if n, _ := st.IntrusionNodes(ctx, store.WholeFleet); len(n) != 1 || n[0].Pending != 0 || !n[0].Validated {
		t.Fatalf("machine : %+v", n)
	}
	if err := Validate(ctx, st, "k3s", at); err != nil {
		t.Fatal(err)
	}
	pass()
	if _, ok := open(t, st, "k3s")[key]; !ok {
		t.Fatal("valider la machine a réglé le « Disparu »")
	}
	m.Files[env] = content
	pass()
	if g, ok := open(t, st, "k3s")[key]; ok {
		t.Fatalf("revenu, le « Disparu » reste ouvert : %+v", g)
	}
	if p := pending(); len(p) != 1 || p[0].Key != key {
		t.Fatalf("revenu, il n'est plus à relire : %+v", p)
	}
}
