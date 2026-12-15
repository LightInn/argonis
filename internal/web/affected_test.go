package web

import "testing"

func TestAffectedOf(t *testing.T) {
	raw := `{"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]},{"type":"SEMVER","events":[{"introduced":"5.0.0"},{"last_affected":"5.1.0"}]}],"versions":["4.17.15","4.17.20"]},
	{"package":{"ecosystem":"Go","name":"x/y"},"ranges":[{"events":[{"introduced":"1.2.0"}]}]}]}`
	got := affectedOf(raw)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	a := got[0]
	if a.Name != "lodash" || len(a.Ranges) != 2 || a.Ranges[0] != "toutes les versions à avant 4.17.21" ||
		a.Ranges[1] != "de 5.0.0 jusqu'à 5.1.0" || len(a.Fixed) != 1 || a.Fixed[0] != "4.17.21" || len(a.Versions) != 2 {
		t.Errorf("lodash : %+v", a)
	}
	if got[1].Ranges[0] != "de 1.2.0 et suivantes (pas de correctif connu)" || len(got[1].Fixed) != 0 {
		t.Errorf("sans correctif : %+v", got[1])
	}
	if affectedOf("") != nil || affectedOf("{pas du json") != nil {
		t.Error("entrées invalides")
	}
}
