package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// checkArgs : les arguments de `argonis check` dans une commande d'exemple, variables
// remplacées par leur valeur.
func checkArgs(t *testing.T, line string, vars map[string]string) []string {
	t.Helper()
	_, after, ok := strings.Cut(line, " check ")
	if !ok {
		t.Fatalf("pas de « argonis check » dans %q", line)
	}
	for k, v := range vars {
		after = strings.ReplaceAll(after, "$"+k, v)
	}
	return strings.Fields(strings.ReplaceAll(after, `"`, ""))
}

// TestCIExamples : les exemples de docs/exemples se lisent (YAML valide) et leurs commandes
// `argonis check` sont acceptées telles quelles.
func TestCIExamples(t *testing.T) {
	var gh struct {
		Jobs map[string]struct {
			Steps []struct{ Name, Run string } `yaml:"steps"`
		} `yaml:"jobs"`
	}
	readYAML(t, "../../docs/exemples/github-actions.yml", &gh)
	runs := 0
	for _, s := range gh.Jobs["check"].Steps {
		if strings.Contains(s.Run, "argonis\" check ") {
			runs++
			if _, err := parseCheck(checkArgs(t, strings.TrimSpace(s.Run), nil), io.Discard); err != nil {
				t.Errorf("GitHub Actions, étape %q : %v", s.Name, err)
			}
		}
	}
	if runs != 1 {
		t.Fatalf("GitHub Actions : %d étapes d'analyse", runs)
	}

	var gl map[string]struct {
		Variables    map[string]string `yaml:"variables"`
		BeforeScript []string          `yaml:"before_script"`
		Script       []string          `yaml:"script"`
		Artifacts    struct {
			When    string            `yaml:"when"`
			Paths   []string          `yaml:"paths"`
			Reports map[string]string `yaml:"reports"`
		} `yaml:"artifacts"`
	}
	readYAML(t, "../../docs/exemples/gitlab-ci.yml", &gl)
	job, ok := gl["argonis"]
	if !ok || len(job.Script) != 1 || job.Artifacts.When != "always" {
		t.Fatalf("GitLab CI : %+v", gl)
	}
	if !regexp.MustCompile(`^v\d+\.\d+\.\d+$`).MatchString(job.Variables["ARGONIS_VERSION"]) {
		t.Errorf("version épinglée : %q", job.Variables["ARGONIS_VERSION"])
	}
	c, err := parseCheck(checkArgs(t, job.Script[0], job.Variables), io.Discard)
	if err != nil || c.output != job.Artifacts.Paths[0] || c.format != "codequality" || job.Artifacts.Reports["codequality"] != c.output {
		t.Errorf("GitLab CI : %v (rapport %q au format %s, artefact %v, rapports %v)", err, c.output, c.format, job.Artifacts.Paths, job.Artifacts.Reports)
	}
	// La commande de référence du commentaire est acceptée aussi.
	if _, err := parseCheck([]string{".", "--write-baseline", filepath.Join(t.TempDir(), ".argonis-baseline.json")}, io.Discard); err != nil {
		t.Errorf("--write-baseline : %v", err)
	}
}

func readYAML(t *testing.T, path string, v any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(b, v); err != nil {
		t.Fatalf("%s : %v", path, err)
	}
}
