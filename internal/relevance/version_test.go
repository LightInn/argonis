package relevance

import "testing"

// Issue 39 : le module principal de Grafana, compilé sans version (« (devel) »), était comparé
// comme une version très ancienne : CVE-2021-39226 (KEV, corrigée en 7.5.11) sortait urgente.
// Version inconnue : ni comparée ni urgente, masquée avec sa raison, même exploitée.
func TestUnknownGoVersion(t *testing.T) {
	for _, v := range []string{"(devel)"} {
		r := Assess(Input{Ecosystem: "Go", Package: "github.com/grafana/grafana", Version: v, KEV: true, Exposed: true, Fixed: "7.5.11"})
		if r.Level != Unlikely || len(r.Reasons) == 0 || r.Reasons[0].Code != "version_unknown" || r.Reasons[0].Basis != Detected {
			t.Errorf("%q : %+v", v, r)
		}
	}
	// Une pseudo-version de dépendance est une vraie version (antérieure à la première étiquette).
	r := Assess(Input{Ecosystem: "Go", Package: "golang.org/x/crypto", Version: "0.0.0-20220722155217-630584e8d5aa", KEV: true})
	if r.Level != Relevant {
		t.Errorf("pseudo-version de dépendance : %+v", r)
	}
	if !UnknownVersion("Go", "(devel)") || UnknownVersion("npm", "(devel)") || UnknownVersion("Go", "14.5.1") {
		t.Error("UnknownVersion")
	}
}
