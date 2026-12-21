package services

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Format réel de /proc/net/fib_trie et /proc/net/if_inet6 (noyau 7.3, extrait d'un poste avec
// Docker), plus une adresse publique ajoutée pour le test.
const fibTrie = `Main:
  +-- 0.0.0.0/0 3 0 4
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
           |-- 127.0.0.1
              /32 host LOCAL
        +-- 172.17.0.0/31 1 0 0
           |-- 172.17.0.0
              /16 link UNICAST
           |-- 172.17.0.1
              /32 host LOCAL
        |-- 172.17.255.255
           /32 link BROADCAST
     |-- 192.168.1.157
        /32 host LOCAL
     |-- 203.0.113.7
        /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 4
     |-- 192.168.1.157
        /32 host LOCAL
`

const ifInet6 = `fe80000000000000a46ef1cb1e6aa931 02 40 20 80  enp42s0
fd7761b6f976f1170923d0ca9cc10d81 02 40 00 00  enp42s0
00000000000000000000000000000001 01 80 10 80       lo
`

func TestReadAddrs(t *testing.T) {
	dir := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "net"), 0o755))
	must(t, os.WriteFile(filepath.Join(dir, "net", "fib_trie"), []byte(fibTrie), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "net", "if_inet6"), []byte(ifInet6), 0o600))
	got := ReadAddrs(dir)
	want := []string{"203.0.113.7", "172.17.0.1", "192.168.1.157", "fd77:61b6:f976:f117:923:d0ca:9cc1:d81"}
	if !slices.Equal(got, want) {
		t.Errorf("adresses %v, attendu %v", got, want)
	}
	if !HasPublicAddr(got) || HasPublicAddr(slices.DeleteFunc(slices.Clone(got), func(s string) bool { return s == "203.0.113.7" })) {
		t.Error("HasPublicAddr")
	}
	// Hôte Coolify : un pont par application. La borne ne coupe que des privées : l'IPv6
	// publique, triée après toutes les IPv4, est gardée.
	var fib strings.Builder
	fib.WriteString("Main:\n")
	for i := range 70 {
		fmt.Fprintf(&fib, "     |-- 10.%d.0.1\n        /32 host LOCAL\n", i)
	}
	must(t, os.WriteFile(filepath.Join(dir, "net", "fib_trie"), []byte(fib.String()), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "net", "if_inet6"), []byte("2a01000000000000000000000000000a 02 40 00 00 eth0\n"), 0o600))
	if got := ReadAddrs(dir); len(got) != MaxAddrs || got[0] != "2a01::a" || !HasPublicAddr(got) {
		t.Errorf("70 ponts et une IPv6 publique : %d adresses, %v…", len(got), got[:2])
	}
	if ReadAddrs(t.TempDir()) != nil {
		t.Error("/proc/net illisible : inconnu")
	}
	for s, want := range map[string]bool{"100.101.102.103": false, "10.1.2.3": false, "fd00::1": false, "2001:db8::1": true, "8.8.8.8": true} {
		if PublicIP(netip.MustParseAddr(s)) != want {
			t.Errorf("PublicIP(%s) : attendu %v", s, want)
		}
	}
	// Une écoute sur une adresse Tailscale (CGNAT) n'est pas publique.
	if PublicAddr("100.101.102.103:5432") || !PublicAddr("0.0.0.0:5432") {
		t.Error("PublicAddr")
	}
}

// Clouds à NAT 1:1 reconnus par leurs fichiers DMI ; une machine physique ne l'est pas.
func TestCloud(t *testing.T) {
	for want, files := range map[string]map[string]string{
		CloudAWS:      {"sys/class/dmi/id/sys_vendor": "Amazon EC2\n"},
		CloudGCP:      {"sys/class/dmi/id/product_name": "Google Compute Engine\n"},
		CloudAzure:    {"sys/class/dmi/id/sys_vendor": "Microsoft Corporation\n"},
		CloudOracle:   {"sys/class/dmi/id/chassis_asset_tag": "OracleCloud.com\n"},
		CloudIBM:      {"sys/class/dmi/id/chassis_asset_tag": "ibmcloud\n"},
		CloudOutscale: {"sys/class/dmi/id/sys_vendor": "3DS Outscale\n"},
		"aws-xen":     {"sys/hypervisor/uuid": "ec2e1916-9099-7caf-fd21-012345abcdef\n"},
		"":            {"sys/class/dmi/id/sys_vendor": "Micro-Star International Co., Ltd.\n", "sys/class/dmi/id/chassis_asset_tag": "To be filled by O.E.M.\n"},
	} {
		root := t.TempDir()
		for f, v := range files {
			must(t, os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755))
			must(t, os.WriteFile(filepath.Join(root, f), []byte(v), 0o600))
		}
		if want == "aws-xen" {
			want = CloudAWS
		}
		if got := Cloud(root); got != want {
			t.Errorf("%v : %q, attendu %q", files, got, want)
		}
	}
	if !ValidCloud("") || !ValidCloud(CloudGCP) || ValidCloud("<b>") {
		t.Error("ValidCloud")
	}
}
