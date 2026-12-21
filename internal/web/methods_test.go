package web

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"sort"
	"sync"
	"testing"

	"github.com/LightInn/argonis/internal/tmpl"
	tmpltext "github.com/LightInn/argonis/internal/tmpl/text"
)

// Les gabarits n'appellent que des méthodes inscrites (methods_gen.go, voir internal/tmpl).
// Pendant tous les tests du paquet, un nom lu par un gabarit qui est une méthode du type sans
// être inscrit fait échouer la suite : go generate ./internal/web.
var missing = struct {
	sync.Mutex

	seen map[string]bool
}{seen: map[string]bool{}}

func TestMain(m *testing.M) {
	tmpltext.MissingMethod = func(recv reflect.Value, name string) {
		if recv.MethodByName(name).IsValid() {
			missing.Lock()
			missing.seen[fmt.Sprintf("%s.%s", recv.Type(), name)] = true
			missing.Unlock()
		}
	}
	code := m.Run()
	if len(missing.seen) > 0 {
		names := make([]string, 0, len(missing.seen))
		for n := range missing.seen {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Fprintf(os.Stderr, "méthodes appelées par les gabarits sans être inscrites : %v\ngo generate ./internal/web\n", names)
		code = 1
	}
	os.Exit(code)
}

// Les noms lus par les gabarits sont ceux de la dernière génération de methods_gen.go : un
// nouveau nom peut être une méthode à inscrire.
func TestTemplateMethodsUpToDate(t *testing.T) {
	idents, err := tmpl.Identifiers(templateFS, "templates/*.html")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(idents, templateIdents) {
		t.Fatal("les gabarits lisent d'autres noms que lors de la génération : go generate ./internal/web")
	}
}
