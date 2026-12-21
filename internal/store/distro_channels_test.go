package store

import "testing"

func TestDistroNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v1.35.12+k3s1", "v1.35.0+k3s1", true},
		{"v1.35.0+k3s2", "v1.35.0+k3s1", true},
		{"v1.35.0+k3s1", "v1.35.0+k3s1", false},
		{"v1.34.13+k3s1", "v1.35.0+k3s1", false},
		{"v1.36.8+rke2r1", "v1.36.7+rke2r2", true},
		{"v1.35.12+k3s1", "illisible", false},
		{"v1.35.0+k3s1", "v1.35.0-rc1+k3s1", true},
		{"v1.35.0-rc2+k3s1", "v1.35.0-rc1+k3s1", true},
		{"v1.35.0-rc1+k3s1", "v1.34.13+k3s1", true},
	} {
		if got := distroNewer(c.a, c.b); got != c.want {
			t.Errorf("distroNewer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
