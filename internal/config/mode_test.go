package config

import "testing"

// Avant auto, ARGONIS_DOCKER et ARGONIS_INCUS acceptaient tout ce que lit strconv.ParseBool :
// une installation qui a « 1 » ou « True » démarre encore, avec le même sens.
func TestModeBooleans(t *testing.T) {
	cases := map[string]string{"1": "true", "True": "true", "t": "true", "0": "false", "FALSE": "false", "False": "false", "auto": "auto", "": "auto"}
	for v, want := range cases {
		t.Setenv("KUBERNETES_SERVICE_HOST", "")
		t.Setenv("ARGONIS_DOCKER", v)
		t.Setenv("ARGONIS_INCUS", v)
		c := Config{}
		if err := parseRuntimes(&c); err != nil {
			t.Errorf("%q : %v", v, err)
			continue
		}
		if c.Docker != want || c.Incus != want {
			t.Errorf("%q : Docker=%s Incus=%s, attendu %s", v, c.Docker, c.Incus, want)
		}
	}
	t.Setenv("ARGONIS_DOCKER", "oui")
	if err := parseRuntimes(&Config{}); err == nil {
		t.Error("ARGONIS_DOCKER=oui accepté")
	}
}
