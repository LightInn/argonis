package collector

import (
	"strings"
	"testing"
)

// Le journal d'une analyse dit le CPU de chaque étape, dans l'ordre, puis le total.
func TestPhaseClock(t *testing.T) {
	p := newPhaseClock()
	var seen []string
	f := p.wrap(func(phase, _ string, _, _ int) { seen = append(seen, phase) })
	f(PhaseOSV, "", 0, 1)
	f(PhaseVulns, "", 0, 10)
	f(PhaseVulns, "", 5, 10)
	f(PhaseLink, "", 0, 1)
	s := p.summary()
	if len(seen) != 4 {
		t.Fatalf("progression non transmise : %v", seen)
	}
	want := []string{"début ", "osv ", "vulns ", "link ", "total "}
	last := -1
	for _, w := range want {
		i := strings.Index(s, w)
		if i <= last {
			t.Fatalf("résumé %q : %q absent ou mal placé", s, w)
		}
		last = i
	}
	if strings.Count(s, "vulns") != 1 {
		t.Fatalf("une étape ne doit paraître qu'une fois : %q", s)
	}
}
