package inventory

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Issue 38 : sur Debian 13, les bibliothèques que construit le paquet source samba (tevent,
// talloc, tdb, ldb) ont leur propre numéro de version : comparé aux seuils de samba
// (« 2:4.13.2+dfsg-2 » pour Zerologon), « 2:0.16.2+samba4.22.11… » paraissait vulnérable. OSV et
// le suivi de sécurité de Debian comparent la version du paquet source, que dpkg donne dans
// « Source: samba (2:4.22.11+dfsg-0+deb13u3) ». Dans l'autre sens, login et bsdutils (util-linux)
// et gcc (gcc-defaults) ont une époque plus haute que leur source : leurs failles passaient.
const dpkgSamba = `Package: libtevent0t64
Status: install ok installed
Architecture: amd64
Source: samba (2:4.22.11+dfsg-0+deb13u3)
Version: 2:0.16.2+samba4.22.11+dfsg-0+deb13u3
Description: talloc-based event loop library - shared library

Package: libtdb1
Status: install ok installed
Architecture: amd64
Source: samba (2:4.22.11+dfsg-0+deb13u3)
Version: 2:1.4.13+samba4.22.11+dfsg-0+deb13u3
Description: Trivial Database - shared library

Package: samba-libs
Status: install ok installed
Architecture: amd64
Source: samba
Version: 2:4.22.11+dfsg-0+deb13u3
Description: Samba core libraries

Package: login
Status: install ok installed
Architecture: amd64
Source: util-linux (2.41.5-0+deb13u1)
Version: 1:4.16.0-2+really2.41.5-0+deb13u1
Description: system login tools

Package: gcc
Status: install ok installed
Architecture: amd64
Source: gcc-defaults (1.220)
Version: 4:14.2.0-1
Description: GNU C compiler

`

func TestScanHostSourceVersion(t *testing.T) {
	root := t.TempDir()
	for path, content := range map[string]string{
		"etc/os-release":      "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
		"var/lib/dpkg/status": dpkgSamba,
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pkgs, err := ScanHost(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pkgs {
		switch p.Name {
		case "samba":
			if p.Version != "2:4.22.11+dfsg-0+deb13u3" {
				t.Errorf("%s comparé avec %q, pas la version de samba", p.PURL, p.Version)
			}
		case "util-linux":
			if p.Version != "2.41.5-0+deb13u1" {
				t.Errorf("login : %q", p.Version)
			}
		case "gcc-defaults":
			if p.Version != "1.220" {
				t.Errorf("gcc : %q", p.Version)
			}
		default:
			t.Errorf("paquet inattendu : %+v", p)
		}
	}
	if len(pkgs) != 5 {
		t.Errorf("%d paquets, un par binaire attendu (PURL distinctes) : %+v", len(pkgs), pkgs)
	}
}
