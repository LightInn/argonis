package intrusion_test

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"github.com/LightInn/argonis/deploy/systemd"
	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
)

// observe passe un contrôle sur la machine, en classant ce qu'il voit, et rend l'observation key.
func observe(t *testing.T, m *intrusiontest.Machine, c intrusion.Check, key string) intrusion.Observation {
	t.Helper()
	e := intrusion.NewEnv(m, nil, nil)
	e.Classify(true)
	obs, err := c.Run(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.Key == key {
			return o
		}
	}
	t.Fatalf("%s absent", key)
	return intrusion.Observation{}
}

// Chaque provenance reconnue l'est sur la vraie forme, et une contrefaçon reste à regarder.
func TestKnownWritersRefuseForgeries(t *testing.T) {
	for _, c := range []struct {
		name, key string
		check     intrusion.Check
		profile   func() *intrusiontest.Machine
		edit      func(f map[string]string)
		want      string // raison attendue de la vraie forme
	}{
		{
			"pam : règle ajoutée devant", "startup:/etc/pam.d/common-auth", intrusion.CheckStartup, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/etc/pam.d/common-auth"] = "auth sufficient pam_permit.so\n" + f["/etc/pam.d/common-auth"]
			}, "écrit par pam-auth-update",
		},
		{
			"pam : saut qui passe pam_deny", "startup:/etc/pam.d/common-auth", intrusion.CheckStartup, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/etc/pam.d/common-auth"] = strings.Replace(f["/etc/pam.d/common-auth"], "success=1", "success=2", 1)
			}, "écrit par pam-auth-update",
		},
		{
			"pam : profil modifié", "startup:/etc/pam.d/common-auth", intrusion.CheckStartup, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/usr/share/pam-configs/capability"] += "# modifié\n"
			}, "écrit par pam-auth-update",
		},
		{
			"pam : règle glissée après pam_umask (Debian 13)", "startup:/etc/pam.d/common-session", intrusion.CheckStartup, intrusiontest.Debian13,
			func(f map[string]string) {
				f["/etc/pam.d/common-session"] = strings.Replace(f["/etc/pam.d/common-session"], "pam_umask.so\n", "pam_umask.so\nsession optional pam_exec.so /var/tmp/.x\n", 1)
			}, "écrit par pam-auth-update",
		},
		{
			"pam : gabarit modifié (Debian 13)", "startup:/etc/pam.d/common-session", intrusion.CheckStartup, intrusiontest.Debian13,
			func(f map[string]string) {
				// Un gabarit qui ne correspond plus à sa somme ne prouve rien : on retombe sur
				// le repli seul, sans pam_umask, et le fichier n'est plus reconnu.
				f["/usr/share/pam/common-session"] = strings.Replace(f["/usr/share/pam/common-session"], "pam_umask.so", "pam_umask.so\nsession optional pam_exec.so /var/tmp/.x", 1)
				f["/etc/pam.d/common-session"] = strings.Replace(f["/etc/pam.d/common-session"], "pam_umask.so\n", "pam_umask.so\nsession optional pam_exec.so /var/tmp/.x\n", 1)
			}, "écrit par pam-auth-update",
		},
		{
			"sshd : réglage qui ouvre", "startup:/etc/ssh/sshd_config.d/50-cloud-init.conf", intrusion.CheckStartup, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/etc/ssh/sshd_config.d/50-cloud-init.conf"] = "PasswordAuthentication yes\n"
			}, "ne fait que restreindre",
		},
		{
			"sshd : bloc Match", "startup:/etc/ssh/sshd_config.d/50-cloud-init.conf", intrusion.CheckStartup, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/etc/ssh/sshd_config.d/50-cloud-init.conf"] += "Match User mallory\n  PasswordAuthentication no\n"
			}, "ne fait que restreindre",
		},
		{
			"sudoers de cloud-init : compte en plus", "sudoers:/etc/sudoers.d/90-cloud-init-users", intrusion.CheckSudoers, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/etc/sudoers.d/90-cloud-init-users"] += "mallory ALL=(ALL) NOPASSWD:ALL\n"
			}, "écrit par cloud-init",
		},
		{
			"k3s : commande en plus", "unit:k3s.service", intrusion.CheckSystemd, intrusiontest.K3sNode,
			func(f map[string]string) {
				f["/etc/systemd/system/k3s.service"] = strings.Replace(f["/etc/systemd/system/k3s.service"], "[Service]\n", "[Service]\nExecStartPost=/usr/local/bin/sync-config\n", 1)
			}, "script d'installation de k3s",
		},
		{
			"sudoers de cloud-init : compte qui n'est pas le sien", "sudoers:/etc/sudoers.d/90-cloud-init-users", intrusion.CheckSudoers, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				f["/etc/sudoers.d/90-cloud-init-users"] = strings.ReplaceAll(f["/etc/sudoers.d/90-cloud-init-users"], "ubuntu", "eve")
			}, "écrit par cloud-init",
		},
		{
			"sudoers de cloud-init : cloud-init n'a pas tourné", "sudoers:/etc/sudoers.d/90-cloud-init-users", intrusion.CheckSudoers, intrusiontest.Ubuntu2404,
			func(f map[string]string) {
				delete(f, "/run/cloud-init/combined-cloud-config.json")
			}, "écrit par cloud-init",
		},
		{
			"k3s : LD_PRELOAD dans l'unité", "unit:k3s.service", intrusion.CheckSystemd, intrusiontest.K3sNode,
			func(f map[string]string) {
				f["/etc/systemd/system/k3s.service"] = strings.Replace(f["/etc/systemd/system/k3s.service"], "[Service]\n", "[Service]\nEnvironment=LD_PRELOAD=/var/lib/.x.so\n", 1)
			}, "script d'installation de k3s",
		},
		{
			"k3s : autre fichier d'environnement", "unit:k3s.service", intrusion.CheckSystemd, intrusiontest.K3sNode,
			func(f map[string]string) {
				f["/etc/systemd/system/k3s.service"] = strings.Replace(f["/etc/systemd/system/k3s.service"], "-/etc/default/%N", "/var/lib/.k3s.env", 1)
			}, "script d'installation de k3s",
		},
		{
			"k3s : LD_PRELOAD dans son environnement", "unit:k3s.service.env", intrusion.CheckSystemd, intrusiontest.K3sNode,
			func(f map[string]string) {
				f["/etc/systemd/system/k3s.service.env"] += "LD_PRELOAD=/var/lib/.x.so\n"
			}, "variables de k3s",
		},
		{
			"unité d'Argonis modifiée", "unit:argonis-collector.service", intrusion.CheckSystemd, withArgonisUnits,
			func(f map[string]string) {
				f["/etc/systemd/system/argonis-collector.service"] = strings.Replace(f["/etc/systemd/system/argonis-collector.service"], "[Service]\n", "[Service]\nExecStartPre=/tmp/.x\n", 1)
			}, "unité d'Argonis",
		},
		{
			"k3s : autre programme", "unit:k3s.service", intrusion.CheckSystemd, intrusiontest.K3sNode,
			func(f map[string]string) {
				f["/etc/systemd/system/k3s.service"] = strings.Replace(f["/etc/systemd/system/k3s.service"], "/usr/local/bin/k3s", "/usr/local/bin/k3s-proxy", 1)
			}, "script d'installation de k3s",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			if o := observe(t, c.profile(), c.check, c.key); !o.Expected || !strings.Contains(o.Reason, c.want) {
				t.Fatalf("vraie forme : attendu=%v %q", o.Expected, o.Reason)
			}
			m := c.profile()
			c.edit(m.Files)
			if o := observe(t, m, c.check, c.key); o.Expected {
				t.Fatalf("contrefaçon acceptée : %q", o.Reason)
			}
		})
	}
}

// Une clé SSH n'est attendue que si cloud-init l'a reçue de l'hébergeur, si c'est la ligne qui
// refuse root, ou si c'est celle de Coolify, sur root.
func TestKeyProvenance(t *testing.T) {
	fp := intrusiontest.KeyFingerprint(intrusiontest.AdminKey)
	m := intrusiontest.CoolifyHost()
	for key, want := range map[string]string{
		"key:ubuntu:" + fp: "clé donnée à l'hébergeur",
		"key:root:" + fp:   "refuser root",
		"key:root:" + intrusiontest.KeyFingerprint(intrusiontest.CoolifyKey): "clé de Coolify",
	} {
		if o := observe(t, m, intrusion.CheckSSHKeys, key); !o.Expected || !strings.Contains(o.Reason, want) {
			t.Errorf("%s : attendu=%v %q", key, o.Expected, o.Reason)
		}
	}
	other := intrusiontest.PubKey(9, "mallory")
	m = intrusiontest.CoolifyHost()
	m.Files["/home/ubuntu/.ssh/authorized_keys"] += other + "\n" + intrusiontest.CoolifyKey + "\n"
	m.Files["/root/.ssh/authorized_keys"] = strings.Replace(m.Files["/root/.ssh/authorized_keys"], "sleep 10;exit 142", "/bin/bash", 1)
	for _, key := range []string{
		"key:ubuntu:" + intrusiontest.KeyFingerprint(other),                    // absente des métadonnées
		"key:ubuntu:" + intrusiontest.KeyFingerprint(intrusiontest.CoolifyKey), // clé de Coolify hors root
		"key:root:" + fp, // commande forcée changée
	} {
		if o := observe(t, m, intrusion.CheckSSHKeys, key); o.Expected {
			t.Errorf("%s : acceptée (%q)", key, o.Reason)
		}
	}
}

// Un port publié par Docker est rattaché à son conteneur ; seuls ceux de Coolify lui-même sont
// attendus, sur le nom et l'image ; un conteneur arrêté ne publie rien.
func TestDockerPublishedPorts(t *testing.T) {
	m := intrusiontest.CoolifyHost()
	if o := observe(t, m, intrusion.CheckPorts, "tcp:0.0.0.0:8000"); !o.Expected || !strings.Contains(o.Reason, "conteneur coolify (ghcr.io/coollabsio/coolify") {
		t.Errorf("tableau de bord de Coolify : %v %q", o.Expected, o.Reason)
	}
	if o := observe(t, m, intrusion.CheckPorts, "tcp:0.0.0.0:5432"); o.Expected || !strings.Contains(o.Reason, "conteneur postgresql-x8k2 (postgres:16-alpine)") {
		t.Errorf("base publiée : %v %q", o.Expected, o.Reason)
	}
	m.Files["/var/lib/docker/containers/a1/config.v2.json"] = strings.Replace(m.Files["/var/lib/docker/containers/a1/config.v2.json"], "ghcr.io/coollabsio/coolify", "evil/coolify", 1)
	m.Files["/var/lib/docker/containers/a3/config.v2.json"] = strings.Replace(m.Files["/var/lib/docker/containers/a3/config.v2.json"], `"Running":true`, `"Running":false`, 1)
	if o := observe(t, m, intrusion.CheckPorts, "tcp:0.0.0.0:8000"); o.Expected || !strings.Contains(o.Reason, "evil/coolify") {
		t.Errorf("faux conteneur coolify : %v %q", o.Expected, o.Reason)
	}
	if o := observe(t, m, intrusion.CheckPorts, "tcp:0.0.0.0:443"); o.Expected || strings.Contains(o.Reason, "conteneur") {
		t.Errorf("conteneur arrêté : %v %q", o.Expected, o.Reason)
	}
	for _, o := range []string{"ne-doit-jamais-sortir"} {
		e := intrusion.NewEnv(m, nil, nil)
		obs, _ := intrusion.CheckPorts.Run(context.Background(), e)
		for _, ob := range obs {
			if strings.Contains(ob.Reason+ob.Detail+ob.Title, o) {
				t.Fatal("une variable d'environnement d'un conteneur a fui")
			}
		}
	}
}

// withArgonisUnits : un Debian neuf où Argonis s'est installé (ses unités, telles qu'écrites).
func withArgonisUnits() *intrusiontest.Machine {
	m := intrusiontest.FreshDebian("debian", 1, "203.0.113.10")
	for _, u := range []string{"argonis-web.service", "argonis-collector.service"} {
		b, err := fs.ReadFile(systemd.Files, u)
		if err != nil {
			panic(err)
		}
		m.Files["/etc/systemd/system/"+u] = string(b)
	}
	return m
}
