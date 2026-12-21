package systemd

import (
	"strconv"
	"strings"
	"testing"
)

func unitKeys(t *testing.T, name string) map[string]string {
	t.Helper()
	b, err := Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "[") {
			keys[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return keys
}

// Argonis partage l'hôte avec ce qu'il surveille : chaque service est borné (CPU, mémoire,
// disque, processus) et sacrifié en premier si la machine manque de mémoire.
func TestUnitsAreBounded(t *testing.T) {
	for _, name := range []string{"argonis-collector.service", "argonis-secondary.service", "argonis-web.service"} {
		k := unitKeys(t, name)
		for _, must := range []string{"Nice", "CPUWeight", "CPUQuota", "IOWeight", "MemoryHigh", "MemoryMax", "MemorySwapMax", "TasksMax", "OOMScoreAdjust"} {
			if k[must] == "" {
				t.Errorf("%s : %s manquant", name, must)
			}
		}
		if size(k["MemoryHigh"]) >= size(k["MemoryMax"]) {
			t.Errorf("%s : MemoryHigh (%s) doit être sous MemoryMax (%s)", name, k["MemoryHigh"], k["MemoryMax"])
		}
	}
	// Les services de collecte travaillent en arrière-plan : disque en classe « idle », un cœur
	// au plus, et un poids faible (100 par défaut) qui les fait passer après les applications.
	for _, name := range []string{"argonis-collector.service", "argonis-secondary.service"} {
		k := unitKeys(t, name)
		if k["IOSchedulingClass"] != "idle" {
			t.Errorf("%s : le disque doit passer après tout le reste", name)
		}
		if q, _ := strconv.Atoi(strings.TrimSuffix(k["CPUQuota"], "%")); q == 0 || q > 100 {
			t.Errorf("%s : CPUQuota=%s, au plus un cœur (100%%)", name, k["CPUQuota"])
		}
		if w, _ := strconv.Atoi(k["CPUWeight"]); w == 0 || w > 10 {
			t.Errorf("%s : CPUWeight=%s, au plus 10", name, k["CPUWeight"])
		}
	}
}

func size(s string) int {
	if s == "" {
		return 0
	}
	n, _ := strconv.Atoi(s[:len(s)-1])
	return n << map[byte]int{'K': 10, 'M': 20, 'G': 30}[s[len(s)-1]]
}
