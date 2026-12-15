package ingest

import "testing"

func TestStableName(t *testing.T) {
	for in, want := range map[string]string{
		"app123-104512345678": "app123",
		"umami-svc456":        "umami-svc456",
		"postgres-16":         "postgres-16",
	} {
		if got := StableName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if TargetID("vps2", "container", "app123-104512345678") != "vps2/container:app123" || TargetID("vps2", "host", "") != "vps2/host" {
		t.Error("TargetID")
	}
}

func TestValidNodeName(t *testing.T) {
	for n, want := range map[string]bool{"vps-2.example": true, "a": true, "": false, "-x": false, "a/b": false, "x y": false} {
		if ValidNodeName(n) != want {
			t.Errorf("%q", n)
		}
	}
}
