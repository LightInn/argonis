package settings

import "testing"

// Chaque champ décrit dans Fields a sa place dans la configuration, et réciproquement :
// un réglage oublié serait enregistré sans jamais être appliqué.
func TestBindingsCoverFields(t *testing.T) {
	keys := map[string]bool{}
	for _, f := range Fields {
		keys[f.Key] = true
		if _, ok := bindings[f.Key]; !ok {
			t.Errorf("le champ %q n'est relié à aucun réglage de la configuration", f.Key)
		}
	}
	for k := range bindings {
		if !keys[k] {
			t.Errorf("le réglage %q n'a pas de champ dans Fields", k)
		}
	}
}
