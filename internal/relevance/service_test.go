package relevance

import "testing"

// Un serveur arrêté ou qui n'écoute qu'en local : dit en raison observée, sauf faille exploitée.
func TestServiceReach(t *testing.T) {
	base := Input{Ecosystem: "Debian:12", Package: "postgresql-15", Listening: true, Vuln: Features{AV: "N"}}
	with := func(f func(*Input)) Input { in := base; f(&in); return in }
	cases := []struct {
		name string
		in   Input
		want string
		code string
	}{
		{"arrêté", with(func(i *Input) { i.Service, i.Listening = ServiceStopped, false }), Unlikely, "service_stopped"},
		{"boucle locale", with(func(i *Input) { i.Service = ServiceLoopback }), Unlikely, "service_loopback"},
		{"boucle locale, vecteur local", with(func(i *Input) { i.Service, i.Vuln.AV = ServiceLoopback, "L" }), Relevant, ""},
		{"arrêté mais exploité en vrai", with(func(i *Input) { i.Service, i.KEV = ServiceStopped, true }), Relevant, "kev"},
		{"boucle locale mais exploité en vrai", with(func(i *Input) { i.Service, i.KEV = ServiceLoopback, true }), Relevant, "kev"},
		{"joignable", base, Relevant, ""},
	}
	for _, c := range cases {
		r := Assess(c.in)
		if r.Level != c.want || (c.code != "" && !has(r, c.code)) {
			t.Errorf("%s : %s %v", c.name, r.Level, reasonCodes(r))
		}
		for _, x := range r.Reasons {
			if (x.Code == "service_stopped" || x.Code == "service_loopback") && x.Basis != Detected {
				t.Errorf("%s : %s n'est pas un fait observé", c.name, x.Code)
			}
		}
	}
}
