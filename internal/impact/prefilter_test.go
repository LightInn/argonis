package impact

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// Le préfiltre ne change aucun classement : mêmes résultats que les expressions seules, sur
// des textes faits de morceaux des règles, en casse mêlée, avec ſ et le signe kelvin.
func TestPrefilterSameResult(t *testing.T) {
	var words []string
	for _, r := range rules {
		words = append(words, r.lits...)
	}
	words = append(words, "remote", "code", "the", "an", "of", "-", ".", "privilege", "escalation", "\u017f", "\u212a", "injection", "of service", "denial")
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		var b strings.Builder
		for range 1 + r.IntN(12) {
			w := words[r.IntN(len(words))]
			switch {
			case r.IntN(3) == 0:
				w = strings.ToUpper(w)
			case r.IntN(4) == 0: // ſ et kelvin au milieu d'un mot : l'expression les confond avec s et k
				w = strings.NewReplacer("s", "\u017f", "k", "\u212a").Replace(w)
			case r.IntN(3) == 0 && len(w) > 2:
				w = w[:len(w)/2] + " " + w[len(w)/2:]
			}
			b.WriteString(w)
			if r.IntN(2) == 0 {
				b.WriteByte(' ')
			}
		}
		text := b.String()
		got, gotOK := match(text)
		want, wantOK := Other, false
		for _, rl := range rules {
			if rl.re.MatchString(text) {
				want, wantOK = rl.tag, true
				break
			}
		}
		if got != want || gotOK != wantOK {
			t.Fatalf("%q : %s, sans préfiltre %s", text, got.Code, want.Code)
		}
	}
}
