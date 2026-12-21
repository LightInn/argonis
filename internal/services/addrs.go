package services

import (
	"bufio"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// MaxAddrs borne les adresses d'une machine dans son rapport (ponts Docker compris).
const MaxAddrs = 64

// ReadAddrs : les adresses de la machine, lues dans /proc/net de l'espace réseau du collecteur
// (celui de ses sockets en écoute), sans rien exécuter : IPv4 dans fib_trie (« /32 host
// LOCAL »), IPv6 dans if_inet6. La boucle locale et les adresses de lien sont omises. nil :
// illisible ou aucune adresse, donc inconnu.
func ReadAddrs(procDir string) []string {
	var out []netip.Addr
	for _, a := range append(readFib(procDir), readInet6(procDir)...) {
		a = a.Unmap()
		if a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	// Les publiques d'abord : la borne ne coupe que des privées (ponts Docker d'un hôte
	// Coolify, une par application ; une IPv6 publique se trierait après toutes les IPv4).
	slices.SortFunc(out, func(a, b netip.Addr) int {
		if pa, pb := PublicIP(a), PublicIP(b); pa != pb {
			if pa {
				return -1
			}
			return 1
		}
		return a.Compare(b)
	})
	if len(out) > MaxAddrs {
		out = out[:MaxAddrs]
	}
	strs := make([]string, len(out))
	for i, a := range out {
		strs[i] = a.String()
	}
	if len(strs) == 0 {
		return nil
	}
	return strs
}

// readFib : les adresses IPv4 locales de /proc/net/fib_trie (« |-- A » suivi de « /32 host LOCAL »).
func readFib(procDir string) []netip.Addr {
	f, err := os.Open(filepath.Join(procDir, "net", "fib_trie"))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	var out []netip.Addr
	var last netip.Addr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if s, ok := strings.CutPrefix(l, "|-- "); ok {
			last, _ = netip.ParseAddr(s)
		} else if strings.HasPrefix(l, "/32 host LOCAL") {
			out = append(out, last)
		}
	}
	return out
}

// readInet6 : les adresses IPv6 de /proc/net/if_inet6 (32 chiffres hexadécimaux en tête de ligne).
func readInet6(procDir string) []netip.Addr {
	b, err := os.ReadFile(filepath.Join(procDir, "net", "if_inet6"))
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for l := range strings.Lines(string(b)) {
		fl := strings.Fields(l)
		if len(fl) == 0 || len(fl[0]) != 32 {
			continue
		}
		if raw, err := hex.DecodeString(fl[0]); err == nil {
			a, _ := netip.AddrFromSlice(raw)
			out = append(out, a)
		}
	}
	return out
}

// cgnat : 100.64.0.0/10, l'espace partagé des opérateurs et des réseaux superposés (Tailscale) :
// pas plus joignable d'Internet qu'une adresse privée.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// PublicIP : une adresse joignable d'Internet (unicast globale, ni privée, ni ULA, ni CGNAT).
func PublicIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat.Contains(a)
}

// HasPublicAddr : la machine a au moins une adresse publique parmi addrs (adresses textuelles ;
// une adresse illisible compte comme publique, par prudence).
func HasPublicAddr(addrs []string) bool {
	return slices.ContainsFunc(addrs, func(s string) bool {
		a, err := netip.ParseAddr(s)
		return err != nil || PublicIP(a)
	})
}
