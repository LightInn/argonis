package report

import "testing"

func TestSourceVersion(t *testing.T) {
	const want = "2:4.22.11+dfsg-0+deb13u3"
	for _, purl := range []string{
		"pkg:deb/debian/libtevent0t64@2:0.16.2%2Bsamba4.22.11%2Bdfsg-0%2Bdeb13u3?arch=amd64&source=samba&sourceversion=2:4.22.11%2Bdfsg-0%2Bdeb13u3",
		"pkg:deb/debian/libtevent0t64@2:0.16.2+samba4.22.11+dfsg-0+deb13u3?source=samba&sourceversion=2:4.22.11+dfsg-0+deb13u3", // « + » brut
	} {
		if got := SourceVersion("2:0.16.2+samba4.22.11+dfsg-0+deb13u3", purl); got != want {
			t.Errorf("%s : %q", purl, got)
		}
	}
	for _, purl := range []string{"pkg:deb/debian/curl@7.88.1-10?arch=amd64", "pkg:npm/lodash@4.17.21?sourceversion=1", ""} {
		if got := SourceVersion("7.88.1-10", purl); got != "7.88.1-10" {
			t.Errorf("%s : %q", purl, got)
		}
	}
}
