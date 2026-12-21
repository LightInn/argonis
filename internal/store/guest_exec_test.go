package store

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Le préfixe des remèdes d'un invité : son projet et son nom tels quels, ou un gabarit si le shell
// les interpréterait (jamais entre apostrophes, que fish ne lit pas comme sh).
func TestGuestExecPrefix(t *testing.T) {
	for _, c := range []struct {
		d    *report.Deploy
		want string
	}{
		{&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web1"}, "incus exec web1"},
		{&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web1", IncusProject: "default"}, "incus exec web1"},
		{&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "app", IncusProject: "clients"}, "incus exec --project clients app"},
		{&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "x';id;#", IncusProject: "a b"}, "incus exec --project <projet exact> <instance exacte>"},
		{&report.Deploy{Runtime: report.RuntimeProxmox, Instance: "101"}, "pct exec 101"},
		{&report.Deploy{Runtime: report.RuntimeDocker, Instance: "web1"}, ""},
		{nil, ""},
	} {
		if got := guestExec(c.d); got != c.want {
			t.Errorf("%+v : %q, attendu %q", c.d, got, c.want)
		}
	}
}
