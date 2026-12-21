package tmpl

import (
	"bytes"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// La copie est exactement ce que produit le GOROOT courant : une mise à jour de Go (correctif
// de html/template compris) la fait échouer tant que go generate ./internal/tmpl n'est pas passé.
func TestForkMatchesGOROOT(t *testing.T) {
	goroot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Skipf("go env GOROOT : %v", err)
	}
	want, err := Generate(strings.TrimSpace(string(goroot)))
	if err != nil {
		t.Fatal(err)
	}
	have, err := Generated(".")
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range want {
		cur, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(cur, b) {
			t.Errorf("%s diffère de la bibliothèque standard : go generate ./internal/tmpl", name)
		}
	}
	for _, name := range have {
		if _, ok := want[name]; !ok {
			t.Errorf("%s n'existe plus dans la bibliothèque standard : go generate ./internal/tmpl", name)
		}
	}
	if len(want) == 0 || !slices.Contains(have, "text/exec.go") {
		t.Fatal("copie vide")
	}
}
