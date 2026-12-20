package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// TestScanDir : un projet npm, ses dépendances de développement repérées, node_modules ignoré.
func TestScanDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package-lock.json", `{"name":"demo","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{
		"":{"name":"demo","version":"1.0.0","dependencies":{"lodash":"4.17.20"},"devDependencies":{"minimist":"1.2.0"}},
		"node_modules/lodash":{"version":"4.17.20"},
		"node_modules/minimist":{"version":"1.2.0","dev":true}}}`)
	write("package.json", `{"name":"demo","version":"1.0.0","dependencies":{"lodash":"4.17.20"},"devDependencies":{"minimist":"1.2.0"}}`)
	write("node_modules/stray/package.json", `{"name":"stray","version":"9.9.9"}`)
	write(".git/package.json", `{"name":"ingit","version":"1.0.0"}`)

	pkgs, err := ScanDir(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Package{}
	for _, p := range pkgs {
		got[p.Name] = p
	}
	if p, ok := got["lodash"]; !ok || p.Version != "4.17.20" || p.DevOnly || p.Location != "package-lock.json" || p.Dep != "direct" {
		t.Errorf("lodash : %+v", p)
	}
	if p := got["minimist"]; !p.DevOnly {
		t.Errorf("minimist devrait être de développement : %+v", p)
	}
	for _, skipped := range []string{"stray", "ingit"} {
		if _, ok := got[skipped]; ok {
			t.Errorf("%s vient d'un dossier ignoré", skipped)
		}
	}
}
