package store

import "testing"

// Les mots de la joignabilité, les mêmes partout : « ouvert sur Internet » seulement quand c'est
// prouvé, « à vérifier » sinon.
func TestReachWords(t *testing.T) {
	for _, c := range []struct {
		h     HostService
		reach string
		label string
	}{
		{HostService{Public: true, Listen: []string{"0.0.0.0:5432"}}, ReachInternet, "écoute en public : 5432"},
		{HostService{Public: true, Unsure: true, Listen: []string{"0.0.0.0:5432"}}, ReachCheck, "écoute sur toutes les interfaces (à vérifier) : 5432"},
		{HostService{Listen: []string{"127.0.0.1:6379"}}, ReachLocal, "écoute en local : 6379"},
		{HostService{}, ReachNone, ""},
	} {
		if r, l := c.h.Reach(), c.h.ReachLabel(); r != c.reach || l != c.label {
			t.Errorf("%v : %q, %q ; attendu %q, %q", c.h.Listen, r, l, c.reach, c.label)
		}
	}
	s := ServicesSummary{Internet: 2, ToCheck: 1}
	if s.InternetLabel() != "2 ouverts sur Internet" || s.ToCheckLabel() != "1 écoute sur toutes les interfaces (à vérifier)" || (ServicesSummary{}).InternetLabel() != "" {
		t.Errorf("comptes : %q, %q", s.InternetLabel(), s.ToCheckLabel())
	}
	for _, c := range []struct {
		open, check int
		want        string
	}{
		{2, 0, "bases ouvertes sur Internet"},
		{0, 2, "bases joignables d'Internet, à vérifier"},
		{1, 1, "bases ouvertes sur Internet ou à vérifier"},
	} {
		if got := ExposeNouns(c.open, c.check)[1]; got != c.want {
			t.Errorf("%d ouvertes, %d à vérifier : %q", c.open, c.check, got)
		}
	}
}
