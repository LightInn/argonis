package inventory

import (
	"debug/elf"
	"os"
	"slices"
	"testing"
)

func TestFuncPackage(t *testing.T) {
	for in, want := range map[string]string{
		"net/http.(*Server).Serve":                             "net/http",
		"net/http.HandlerFunc.ServeHTTP":                       "net/http",
		"main.main":                                            "main",
		"golang.org/x/net/http2.(*Framer).ReadFrame":           "golang.org/x/net/http2",
		"gopkg.in/yaml%2ev3.Unmarshal":                         "gopkg.in/yaml.v3",
		"slices.SortFunc[go.shape.[]string,go.shape.string]":   "slices",
		"example.com/x.(*T[go.shape.struct { a int }]).Method": "example.com/x",
		"runtime.goexit":                                       "runtime",
		"type:.eq.[2]string":                                   "type:",
	} {
		if got := funcPackage(in); got != want && (want != "type:" || got != "") {
			t.Errorf("funcPackage(%q) = %q, attendu %q", in, got, want)
		}
	}
}

// Le binaire de test est lui-même un exécutable Go : on y retrouve les packages liés.
func TestGoLinkedOnTestBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := os.Open(exe)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := elf.NewFile(f); err != nil {
		t.Skip("pas un exécutable ELF")
	}
	linked, err := GoLinked(f)
	if err != nil {
		t.Fatal(err)
	}
	std := linked["stdlib"]
	for _, want := range []string{"testing", "debug/gosym", "os", "runtime"} {
		if !slices.Contains(std, want) {
			t.Errorf("stdlib devrait lier %q", want)
		}
	}
	for _, absent := range []string{"net/http/cgi", "net/http/fcgi", "net/rpc"} {
		if slices.Contains(std, absent) {
			t.Errorf("stdlib ne devrait pas lier %q", absent)
		}
	}
	if !slices.Contains(linked["github.com/LightInn/argonis"], "github.com/LightInn/argonis/internal/inventory") {
		t.Errorf("module principal: %v", linked["github.com/LightInn/argonis"])
	}
}

func TestAnnotateGo(t *testing.T) {
	exe, _ := os.Executable()
	pkgs := []Package{
		{Ecosystem: "Go", Name: "stdlib", Version: "1.27.5", Location: exe},
		{Ecosystem: "Go", Name: "github.com/x/unseen", Version: "1.0.0", Location: exe},
		{Ecosystem: "Go", Name: "stdlib", Version: "1.27.5", Location: "pas/de/binaire"},
		{Ecosystem: "Go", Name: "example.com/m", Version: "1.0.0", Location: "srv/app/go.mod"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.15", Location: exe},
	}
	annotateGo(pkgs, hostOpener("/"))
	if !pkgs[0].Reach || len(pkgs[0].Linked) == 0 {
		t.Errorf("stdlib du binaire: %+v", pkgs[0])
	}
	if !pkgs[1].Reach || len(pkgs[1].Linked) != 0 {
		t.Errorf("module absent du binaire : analysé mais sans package lié, vu %+v", pkgs[1])
	}
	for _, i := range []int{2, 3, 4} {
		if pkgs[i].Reach {
			t.Errorf("paquet %d: aucune analyse attendue (%+v)", i, pkgs[i])
		}
	}
}

// Issue 39 : le module principal du binaire est repéré ; sa pseudo-version « 0.0.0-… » (aucune
// étiquette atteignable) devient inconnue, celle d'une dépendance reste comparée.
func TestAnnotateGoMain(t *testing.T) {
	exe, _ := os.Executable()
	pkgs := []Package{
		{Ecosystem: "Go", Name: "github.com/LightInn/argonis", Version: "0.0.0-20261221120000-0123456789ab", Location: exe},
		{Ecosystem: "Go", Name: "golang.org/x/crypto", Version: "0.0.0-20220722155217-630584e8d5aa", Location: exe},
	}
	annotateGo(pkgs, hostOpener("/"))
	if !pkgs[0].Main || pkgs[0].Version != "(devel)" {
		t.Errorf("module principal : %+v", pkgs[0])
	}
	if pkgs[1].Main || pkgs[1].Version != "0.0.0-20220722155217-630584e8d5aa" {
		t.Errorf("dépendance : %+v", pkgs[1])
	}
}
