// Commande gen : refait la copie de text/template et html/template (voir internal/tmpl).
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/LightInn/argonis/internal/tmpl"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen :", err)
		os.Exit(1)
	}
}

func run() error {
	goroot, err := exec.CommandContext(context.Background(), "go", "env", "GOROOT").Output()
	if err != nil {
		return err
	}
	files, err := tmpl.Generate(strings.TrimSpace(string(goroot)))
	if err != nil {
		return err
	}
	old, err := tmpl.Generated(".")
	if err != nil {
		return err
	}
	for _, f := range old {
		if _, keep := files[f]; !keep {
			if err := os.Remove(f); err != nil {
				return err
			}
		}
	}
	for name, b := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(name, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}
