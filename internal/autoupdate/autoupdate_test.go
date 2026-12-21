package autoupdate

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const (
	autoUpgrades = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
	// Extrait de 50unattended-upgrades de Debian : la poche principale et celle de sécurité.
	debianOrigins = `Unattended-Upgrade::Origins-Pattern {
//      "origin=Debian,codename=${distro_codename}-updates";
        "origin=Debian,codename=${distro_codename},label=Debian";
        "origin=Debian,codename=${distro_codename},label=Debian-Security";
        "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
};
/* Unattended-Upgrade::Mail "root"; */
`
	ubuntuOrigins = `Unattended-Upgrade::Allowed-Origins {
	"${distro_id}:${distro_codename}";   // commentaire "en fin" de ligne
	"${distro_id}:${distro_codename}-security";
	"${distro_id}ESMApps:${distro_codename}-apps-security";
};
`
	securityList = `Package: libssl3t64
Source: openssl
Version: 3.5.4-1~deb13u1
Architecture: amd64

Package: curl
Version: 8.14.1-2+deb13u2

Package: zlib1g
Source: zlib
Version: 1:1.3.dfsg+really1.3.1-1

Package: absent
Version: 1.0
`
)

var debPkgs = []report.Package{
	{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1-1", PURL: "pkg:deb/debian/libssl3t64@3.5.1-1?arch=amd64"},
	{Ecosystem: "Debian:13", Name: "curl", Version: "8.14.1-2+deb13u2", PURL: "pkg:deb/debian/curl@8.14.1-2%2Bdeb13u2"},
	{Ecosystem: "Debian:13", Name: "zlib", Version: "1:1.3.dfsg+really1.3.1-2", PURL: "pkg:deb/debian/zlib1g@1:1.3.dfsg%2Breally1.3.1-2"}, // plus récente que la poche
}

func debian(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, "usr/bin/unattended-upgrade", "#!/usr/bin/python3\n")
	write(t, root, "etc/apt/apt.conf.d/20auto-upgrades", autoUpgrades)
	write(t, root, "etc/apt/apt.conf.d/50unattended-upgrades", debianOrigins)
	write(t, root, "var/lib/apt/lists/deb.debian.org_debian-security_dists_trixie-security_main_binary-amd64_Packages", securityList)
	write(t, root, "var/lib/apt/lists/deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages", "Package: curl\nVersion: 9.0\n")
	write(t, root, "var/lib/apt/periodic/unattended-upgrades-stamp", "")
	stamp := time.Date(2026, 12, 20, 6, 30, 0, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(root, "var/lib/apt/periodic/unattended-upgrades-stamp"), stamp, stamp); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestReadAPT(t *testing.T) {
	au := Read(debian(t), debPkgs)
	if au == nil || au.Tool != report.AutoAPT || !au.Enabled || au.SecurityOnly || !au.Lists {
		t.Fatalf("unattended-upgrades : %+v", au)
	}
	if !au.LastRun.Equal(time.Date(2026, 12, 20, 6, 30, 0, 0, time.UTC)) {
		t.Errorf("dernier passage : %v", au.LastRun)
	}
	// openssl attend sa version de sécurité ; curl est à jour ; zlib est plus récente que la
	// poche ; la poche principale (curl 9.0) n'est pas lue.
	if !slices.Equal(au.Pending, []string{"openssl"}) {
		t.Errorf("en attente : %v", au.Pending)
	}
}

func TestReadAPTDisabled(t *testing.T) {
	for name, mutate := range map[string]func(root string){
		"Unattended-Upgrade à 0 dans un fichier suivant": func(root string) {
			write(t, root, "etc/apt/apt.conf.d/99local", `APT::Periodic::Unattended-Upgrade "0";`)
		},
		"APT::Periodic::Enable à 0": func(root string) {
			write(t, root, "etc/apt/apt.conf.d/10periodic", `APT::Periodic::Enable "0";`)
		},
		"réglage commenté": func(root string) {
			write(t, root, "etc/apt/apt.conf.d/20auto-upgrades", "// APT::Periodic::Unattended-Upgrade \"1\";\n")
		},
		"aucune origine": func(root string) {
			write(t, root, "etc/apt/apt.conf.d/50unattended-upgrades", "Unattended-Upgrade::Origins-Pattern {\n};\n")
		},
		"minuteur masqué": func(root string) {
			p := filepath.Join(root, "etc/systemd/system/apt-daily-upgrade.timer")
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.Symlink("/dev/null", p); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := debian(t)
			mutate(root)
			if au := Read(root, debPkgs); au == nil || au.Enabled {
				t.Fatalf("dit actif : %+v", au)
			}
		})
	}
}

func TestReadAPTSecurityOnly(t *testing.T) {
	root := debian(t)
	write(t, root, "etc/apt/apt.conf.d/50unattended-upgrades", ubuntuOrigins)
	if au := Read(root, debPkgs); au.SecurityOnly {
		t.Fatalf("la poche principale est autorisée : %+v", au)
	}
	write(t, root, "etc/apt/apt.conf.d/50unattended-upgrades", `Unattended-Upgrade::Allowed-Origins {
	"${distro_id}:${distro_codename}-security";
	"${distro_id}ESMApps:${distro_codename}-apps-security";
	"${distro_id}ESM:${distro_codename}-infra-security";
};`)
	if au := Read(root, debPkgs); !au.Enabled || !au.SecurityOnly {
		t.Fatalf("sécurité seule : %+v", au)
	}
	_ = os.RemoveAll(filepath.Join(root, "var/lib/apt/lists"))
	if au := Read(root, debPkgs); au.Lists || au.Pending != nil {
		t.Fatalf("listes absentes : %+v", au)
	}
}

func TestReadDNF(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/dnf/automatic.conf", "[commands]\nupgrade_type = security\napply_updates = yes\n[emitters]\napply_updates = no\n")
	if au := Read(root, nil); au == nil || au.Tool != report.AutoDNF || au.Enabled {
		t.Fatalf("sans minuteur : %+v", au)
	}
	write(t, root, "etc/systemd/system/timers.target.wants/dnf-automatic.timer", "")
	write(t, root, "var/lib/systemd/timers/stamp-dnf-automatic.timer", "")
	au := Read(root, nil)
	if !au.Enabled || !au.SecurityOnly || au.LastRun.IsZero() {
		t.Fatalf("dnf-automatic : %+v", au)
	}
	write(t, root, "etc/dnf/automatic.conf", "[commands]\napply_updates = no\n")
	if au := Read(root, nil); au.Enabled {
		t.Fatalf("téléchargement seul : %+v", au)
	}
	write(t, root, "etc/systemd/system/timers.target.wants/dnf-automatic-install.timer", "")
	if au := Read(root, nil); !au.Enabled {
		t.Fatalf("minuteur d'installation : %+v", au)
	}
	if au := Read(t.TempDir(), nil); au != nil {
		t.Fatalf("aucun outil : %+v", au)
	}
}
