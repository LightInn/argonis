package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCg(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// La limite d'un service systemd (MemoryMax/MemoryHigh) ou d'un conteneur est lue dans le cgroup
// du processus, en remontant les parents : c'est la plus basse qui compte.
func TestCgroupMemLimit(t *testing.T) {
	root := t.TempDir()
	writeCg(t, root, "memory.max", "max\n")
	writeCg(t, root, "system.slice/memory.max", "4294967296\n")
	writeCg(t, root, "system.slice/argonis-web.service/memory.max", "max\n")
	writeCg(t, root, "system.slice/argonis-web.service/memory.high", "268435456\n")
	if got := cgroupMemLimit(root, "0::/system.slice/argonis-web.service\n"); got != 268435456 {
		t.Fatalf("limite %d, attendu 268435456 (memory.high du service)", got)
	}
	if got := cgroupMemLimit(root, "0::/system.slice/other.service\n"); got != 4294967296 {
		t.Fatalf("limite %d, attendu celle de la tranche (4 Gio)", got)
	}
	if got := cgroupMemLimit(t.TempDir(), "0::/x\n"); got != 0 {
		t.Fatalf("sans cgroup lisible : %d, attendu 0 (inconnu)", got)
	}
	if got := cgroupMemLimit(root, "12:memory:/legacy\n"); got != 0 {
		t.Fatalf("cgroup v1 non reconnu : %d, attendu 0", got)
	}
}

// Le plafond du runtime reste sous la limite du cgroup : au-dessus, le ramasse-miettes ne
// ralentit qu'après que le noyau a tué le processus.
func TestMemLimitFor(t *testing.T) {
	const mi = 1 << 20
	for _, c := range []struct{ def, cg, want int64 }{
		{2048 * mi, 0, 2048 * mi},        // pas de limite connue : la valeur par défaut
		{2048 * mi, 1024 * mi, 870 * mi}, // conteneur de 1 Gio : 85 %
		{512 * mi, 4096 * mi, 512 * mi},  // la limite du cgroup est plus large : le défaut prime
		{2048 * mi, 60 * mi, 64 * mi},    // jamais sous un plancher raisonnable
	} {
		if got := memLimitFor(c.def, c.cg); got/mi != c.want/mi {
			t.Errorf("défaut %d cgroup %d : %d Mio, attendu %d", c.def/mi, c.cg/mi, got/mi, c.want/mi)
		}
	}
}

// Le nombre de threads ne dépasse ni le plafond voulu, ni ce que le runtime a déduit du quota CPU
// du cgroup (CPUQuota de l'unité, limite du conteneur) : au-delà, le noyau ralentit le processus
// par à-coups, ce qui se voit en latence.
func TestProcsFor(t *testing.T) {
	for _, c := range []struct{ def, runtime, want int }{
		{4, 12, 4}, // hôte large, quota absent : le plafond voulu
		{4, 2, 2},  // quota de 2 cœurs : on ne le dépasse pas
		{2, 8, 2},
		{2, 1, 1},
		{4, 0, 4}, // valeur inconnue : le plafond voulu
	} {
		if got := procsFor(c.def, c.runtime); got != c.want {
			t.Errorf("procsFor(%d, %d) = %d, attendu %d", c.def, c.runtime, got, c.want)
		}
	}
}
