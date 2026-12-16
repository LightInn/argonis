package collector

import "testing"

// Le projet « library » de Harbor est rangé parmi les caches d'images publiques par
// PrivateImage ; le motif des images développées le rattrape.
func TestOwnImagesForceLibrary(t *testing.T) {
	pats := []string{"harbor.x/library/*"}
	if !matchesAny(pats, "harbor.x/library/docs-quartz:0.2.1") {
		t.Fatal("library/* doit être reconnu comme développé")
	}
	if matchesAny(pats, "harbor.x/proxy/redis:7") {
		t.Fatal("proxy/* ne doit pas l'être")
	}
	if PrivateImage("harbor.x/library/docs-quartz:0.2.1") {
		t.Fatal("PrivateImage range library en cache : c'est le trou que le réglage comble")
	}
}
