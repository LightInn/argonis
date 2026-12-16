package bump

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const infisicalRelease = `apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: infisical
  namespace: infisical
spec:
  interval: 10m
  chart:
    spec:
      chart: infisical-standalone
      version: "1.12.13"
      sourceRef:
        kind: HelmRepository
        name: infisical-helm-charts
        namespace: infisical
  values:
    infisical:
      image:
        repository: infisical/infisical
        tag: "v0.167.23"
        pullPolicy: IfNotPresent
      replicaCount: 1
`

func find(deps []Dep, name string) *Dep {
	for i := range deps {
		if deps[i].Name == name {
			return &deps[i]
		}
	}
	return nil
}

func TestExtractHelmValuesImageTag(t *testing.T) {
	y := extractYAML([]byte(infisicalRelease))
	d := find(y.deps, "infisical/infisical")
	if d == nil || d.Kind != KindImage || d.Current != "v0.167.23" || d.Line != 20 || d.Owner != "infisical" || d.Namespace != "infisical" {
		t.Fatalf("tag des values non lu : %+v", y.deps)
	}
	if len(y.helm) != 1 || y.helm[0].d.Name != "infisical-standalone" || y.helm[0].d.Owner != "infisical" || y.helm[0].d.Namespace != "infisical" {
		t.Fatalf("chart : %+v", y.helm)
	}
}

func TestExtractHelmValuesImageVariants(t *testing.T) {
	src := func(img string) []byte {
		return []byte("kind: HelmRelease\nmetadata:\n  name: x\n  namespace: n\nspec:\n  values:\n" + img)
	}
	if d := find(extractYAML(src("    image:\n      registry: harbor.example.fr\n      repository: proxy/redis\n      tag: 7.2.4\n")).deps, "harbor.example.fr/proxy/redis"); d == nil || d.Current != "7.2.4" {
		t.Errorf("registry + repository : %+v", d)
	}
	if y := extractYAML(src("    image:\n      tag: 1.2.3\n")); len(y.deps) != 0 {
		t.Errorf("tag sans repository ignoré : %+v", y.deps)
	}
	if y := extractYAML(src("    image:\n      repository: a/b\n      tag: \"{{ .Values.v }}\"\n")); len(y.deps) != 0 {
		t.Errorf("tag modélisé ignoré : %+v", y.deps)
	}
	if y := extractYAML(src("    image:\n      repository: a/b\n      tag: ''\n")); len(y.deps) != 0 {
		t.Errorf("tag vide ignoré : %+v", y.deps)
	}
	if d := find(extractYAML(src("    sidecar:\n      image:\n        repository: a/c\n        tag: 1.25\n")).deps, "a/c"); d == nil || d.Current != "1.25" {
		t.Errorf("image imbriquée, tag numérique : %+v", d)
	}
}

func TestRewriteHelmValuesTag(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "helmrelease.yaml")
	if err := os.WriteFile(p, []byte(infisicalRelease), 0o644); err != nil {
		t.Fatal(err)
	}
	deps, err := ScanDir(dir, "infra")
	if err != nil {
		t.Fatal(err)
	}
	d := find(deps, "infisical/infisical")
	if d == nil {
		t.Fatalf("deps : %+v", deps)
	}
	applied, _, err := Rewrite(dir, []Update{{Dep: *d, Latest: "v0.167.28"}})
	if err != nil || len(applied) != 1 {
		t.Fatalf("%v %v", applied, err)
	}
	b, _ := os.ReadFile(p)
	out := string(b)
	if !strings.Contains(out, `tag: "v0.167.28"`) || !strings.Contains(out, "repository: infisical/infisical") || !strings.Contains(out, `version: "1.12.13"`) {
		t.Errorf("réécriture : %s", out)
	}
}
