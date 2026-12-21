package web

import "testing"

// Plusieurs machines avec des signaux d'intrusion : une seule ligne sur l'aperçu, qui les nomme
// et additionne leurs signaux ; une seule machine garde sa ligne.
func TestIntrusionSum(t *testing.T) {
	if s := sumIntrusions([]intrusionAlert{{"node1", 1, 1}}); s.Nodes != "" {
		t.Errorf("une machine : %+v", s)
	}
	three := []intrusionAlert{{"principal", 3, 1}, {"node1", 1, 1}, {"node2", 2, 0}}
	if s := sumIntrusions(three); s != (intrusionSum{"principal, node1 et node2", 6, 2}) {
		t.Errorf("trois machines : %+v", s)
	}
}
