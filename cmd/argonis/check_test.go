package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/check"
	"github.com/LightInn/argonis/internal/inventory"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

func TestParseCheck(t *testing.T) {
	dir := t.TempDir()
	img := filepath.Join(dir, "app.tar")
	if err := os.WriteFile(img, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := parseCheck([]string{"--format", "sarif", dir, "--kev"}, io.Discard)
	if err != nil || c.opts.Path != dir || c.opts.Kind != check.KindDir || c.format != "sarif" || !c.opts.KEVOnly || c.opts.Min != "" {
		t.Fatalf("dossier entre les options : %+v %v", c, err)
	}
	c, err = parseCheck([]string{"--image", img, "--min", "urgent"}, io.Discard)
	if err != nil || c.opts.Kind != check.KindImage || c.opts.Min != store.PriorityUrgent {
		t.Fatalf("image : %+v %v", c, err)
	}
	if c, err = parseCheck([]string{dir}, io.Discard); err != nil || c.opts.Min != store.PriorityMedium || c.format != check.FormatText {
		t.Fatalf("valeurs par défaut : %+v %v", c, err)
	}
	for _, bad := range [][]string{
		{"--min", "basse", dir},
		{"--format", "xml", dir},
		{dir, dir},
		{"--image", img, dir},
		{"--image", dir},
		{img},
		{filepath.Join(dir, "absent")},
	} {
		if _, err := parseCheck(bad, io.Discard); err == nil {
			t.Errorf("%v accepté", bad)
		}
	}
}

type oneVulnOSV struct{}

func (oneVulnOSV) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	out := make([][]osv.Ref, len(pkgs))
	for i, p := range pkgs {
		if p.Name == "lodash" {
			out[i] = []osv.Ref{{ID: "GHSA-lodash", Modified: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}}
		}
	}
	return out, nil
}

func (oneVulnOSV) GetVuln(context.Context, string) (*osvschema.Vulnerability, []byte, error) {
	raw := []byte(`{"id":"GHSA-lodash","modified":"2026-11-01T00:00:00Z","summary":"Prototype pollution",` +
		`"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],` +
		`"affected":[{"package":{"ecosystem":"npm","name":"lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}]}`)
	v, err := osv.ParseVuln(raw)
	return v, raw, err
}

// TestCheckExitCode : code 3 au-dessus du seuil, 0 en dessous ; le rapport part dans le
// fichier demandé et le résumé reste sur la sortie standard.
func TestCheckExitCode(t *testing.T) {
	src := check.Sources{OSV: oneVulnOSV{}, Scan: func(context.Context, check.Options) ([]inventory.Package, error) {
		return []inventory.Package{{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "package-lock.json", Dep: "direct"}}, nil
	}}
	out := filepath.Join(t.TempDir(), "argonis.sarif")
	c := checkFlags{opts: check.Options{Kind: check.KindDir, Path: ".", Min: store.PriorityMedium}, format: check.FormatSARIF, output: out}
	var stdout bytes.Buffer
	err := checkWith(t.Context(), c, src, &stdout)
	if !errors.Is(err, errAboveThreshold) {
		t.Fatalf("au-dessus du seuil : %v, attendu le code %d", err, errAboveThreshold)
	}
	if b, rerr := os.ReadFile(out); rerr != nil || !strings.Contains(string(b), `"ruleId": "GHSA-lodash"`) {
		t.Fatalf("SARIF : %v\n%s", rerr, b)
	}
	if !strings.Contains(stdout.String(), "ÉCHEC") {
		t.Fatalf("résumé :\n%s", stdout.String())
	}

	c.opts.Min, c.output = store.PriorityHigh, ""
	stdout.Reset()
	if err := checkWith(t.Context(), c, src, &stdout); err != nil {
		t.Fatalf("sous le seuil : %v", err)
	}
	if !strings.Contains(stdout.String(), `"version": "2.1.0"`) {
		t.Fatalf("SARIF sur la sortie standard :\n%s", stdout.String())
	}
}
