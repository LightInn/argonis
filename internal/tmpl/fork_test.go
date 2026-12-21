package tmpl

import (
	"bytes"
	"os"
	"os/exec"
	"runtime"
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

// toolchain : la version de la ligne toolchain de go.mod (1.27.5), le Go dont vient la copie.
func toolchain(t *testing.T) string {
	t.Helper()
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(mod)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "toolchain go"); ok {
			return v
		}
	}
	t.Fatal("go.mod sans ligne toolchain : poste, CI, release et image doivent compiler avec le Go de internal/tmpl")
	return ""
}

// Le Go qui compile (poste, CI, release, image) est celui de la ligne toolchain de go.mod.
// TestForkMatchesGOROOT ne verrait un écart que si html/template a changé entre les deux :
// celui-ci le dit tout de suite, avec quoi faire.
func TestGoIsToolchain(t *testing.T) {
	want := toolchain(t)
	have := strings.TrimPrefix(runtime.Version(), "go")
	have, _, _ = strings.Cut(have, "-") // go1.27.5-X:nodwarf5 (Go d'une distribution)
	have, _, _ = strings.Cut(have, " ")
	if have != want {
		t.Fatalf("compilé avec Go %s, alors que go.mod dit toolchain go%s (le Go dont vient internal/tmpl).\n"+
			"Pour changer de Go : mettre la ligne toolchain de go.mod et l'image golang: du Dockerfile à la même version, "+
			"puis lancer go generate ./internal/tmpl avec ce Go, dans le même commit.\n"+
			"Sinon : compiler avec go%s (GOTOOLCHAIN=auto le télécharge).", have, want, want)
	}
}

// Le Go qui compile l'image est celui de la ligne toolchain de go.mod, dont vient la copie :
// une étiquette flottante (golang:1.27) embarquerait une copie plus ancienne que son Go.
func TestToolchainPinned(t *testing.T) {
	want := toolchain(t)
	docker, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(docker), "golang:"+want+" ") {
		t.Fatalf("le Dockerfile doit construire sur golang:%s, la ligne toolchain de go.mod "+
			"(une montée de Go change les deux, puis go generate ./internal/tmpl)", want)
	}
}
