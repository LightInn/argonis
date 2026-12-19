package collector

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

const e2eRelease = `apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: infisical
  namespace: infisical
spec:
  interval: 10m
  chart:
    spec:
      chart: infisical-standalone
      version: "1.12.18"
      sourceRef:
        kind: HelmRepository
        name: infisical-helm-charts
  values:
    infisical:
      image:
        repository: infisical/infisical
        tag: "v0.167.23"
        pullPolicy: IfNotPresent
`

type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("pas de réseau")
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v : %v\n%s", args, err, out)
	}
}

// Le cas d'Infisical, de bout en bout : le tag est écrit dans les values d'un HelmRelease, le pod
// tourne sous Flux (labels lus sur le Deployment), Renovate a ouvert la PR #457. Argonis doit
// dire « fusionner la PR #457 », sans commande kubectl ni « bump apply ».
func TestEndToEndInfisicalAction(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git absent")
	}
	ctx := context.Background()
	root := t.TempDir()
	// Le dépôt « GitHub » : un dépôt nu local, substitué à l'URL par la configuration git.
	work := filepath.Join(root, "work")
	rel := filepath.Join(work, "flux/tooling/apps/infisical/helmrelease.yaml")
	if err := os.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rel, []byte(e2eRelease), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, work, "init", "-q", "-b", "main")
	git(t, work, "add", "-A")
	git(t, work, "commit", "-q", "-m", "init")
	bare := filepath.Join(root, "bare.git")
	git(t, root, "clone", "-q", "--bare", work, bare)
	gitconfig := filepath.Join(root, "gitconfig")
	if err := os.WriteFile(gitconfig, []byte("[url \"file://"+bare+"\"]\n\tinsteadOf = https://github.com/o/r.git\n[protocol \"file\"]\n\tallow = always\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", gitconfig)

	upd := time.Now().Add(-time.Hour)
	f := &fakeGH{prs: prNode(457, "renovate[bot]", "renovate/infisical-infisical-0.x", upd), files: map[string]string{"457": tagPatch}}
	b, st := prBumper(t, f.start(t), infraRepo)
	b.Checker = &bump.Checker{
		HTTP: &http.Client{Transport: noNetwork{}},
		ListTags: func(_ context.Context, _ string) ([]string, error) {
			return []string{"v0.167.23", "v0.167.28"}, nil
		},
	}

	// Le cluster : le pod d'Infisical, déployé par la HelmRelease « infisical ».
	flux := &report.Deploy{
		Runtime: report.RuntimeKube, Manager: report.ManagerFluxHelm, Namespace: "infisical", Release: "infisical",
		Workload: "Deployment/infisical-infisical-standalone-infisical", Container: "infisical", Chart: "infisical-standalone", ChartVersion: "1.12.18",
	}
	if err := st.ReplacePackages(ctx, "image:inf", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncTargets(ctx, "infra.tooling.tooling-manager-01", []store.Target{{
		ID: "n/container:infisical/infisical", Kind: "container",
		Name: "infisical/infisical", Image: "infisical/infisical:v0.167.23", Source: "image:inf", Project: "infisical", Deploy: flux,
	}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, []store.PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}); err != nil {
		t.Fatal(err)
	}

	if err := b.Once(ctx); err != nil {
		t.Fatalf("surveillance des versions : %v", err)
	}
	if err := b.SyncPRs(ctx); err != nil {
		t.Fatalf("PR : %v", err)
	}
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range plan.Actions {
		if a.Kind != store.ActImage {
			continue
		}
		steps := strings.Join(a.Steps, "\n")
		if !strings.Contains(steps, "Fusionner la PR #457 : infisical/infisical v0.167.23 → v0.167.28 (`flux/tooling/apps/infisical/helmrelease.yaml` ligne 19)") {
			t.Errorf("étapes : %s", steps)
		}
		if a.Command != "" || strings.Contains(steps, "kubectl") || strings.Contains(steps, "rollout restart") || strings.Contains(steps, "argonis bump apply") {
			t.Errorf("ni commande ni kubectl : %q\n%s", a.Command, steps)
		}
		return
	}
	t.Fatalf("pas d'action d'image : %+v", plan.Actions)
}
