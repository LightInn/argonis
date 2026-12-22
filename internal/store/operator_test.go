package store

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Une charge de travail posée par un opérateur : la ressource se change, jamais kubectl set image.
func TestOperatorOwnedWorkload(t *testing.T) {
	d := report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Namespace: "data", Workload: "StatefulSet/logs-es-default", Container: "elasticsearch", Owner: "Elasticsearch.elasticsearch.k8s.elastic.co/logs"}
	a := &Action{Kind: ActImage, Image: "elasticsearch", From: "8.19.5", To: "8.19.9"}
	steps, cmd := deploySteps(a, &d, false, nil)
	if s := strings.Join(steps, "\n"); cmd != "kubectl -n data edit elasticsearch.elasticsearch.k8s.elastic.co logs" || !strings.Contains(s, "spec.version (8.19.9)") || strings.Contains(s, "Manifeste appliqué à la main") {
		t.Errorf("%q\n%s", cmd, s)
	}
	if _, p, ok := placeOf(&d); !ok || p.Manager != report.ManagerOperator || p.Label != "la ressource Elasticsearch data/logs" {
		t.Errorf("objet : %+v", p)
	}
	flux := d
	flux.Manager, flux.Release = report.ManagerFluxKust, "elastic"
	if steps, cmd = deploySteps(a, &flux, false, nil); cmd != "" || !strings.Contains(strings.Join(steps, "\n"), "par Flux (elastic) : la changer dans le dépôt GitOps") {
		t.Errorf("%q\n%s", cmd, steps)
	}
	if s := strings.Join(redeployOn(&d, nil, false), "\n"); strings.Contains(s, "set image") || !strings.Contains(s, "la ressource Elasticsearch logs") {
		t.Errorf("votre image, posée par un opérateur : %s", s)
	}
}

// Un dépôt déclare l'image : ni kubectl set image ni rollout restart, le fichier fait foi.
func TestDeclaredImageHasNoKubectlCommand(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerKubectl, Namespace: "app", Workload: "Deployment/web", Container: "web"}
	declared := []ActionDecl{{Repo: "infra", File: "web.yaml", Line: 3, Current: "1.27.1", Latest: "1.27.4", Name: "nginx"}}
	steps, cmd := imageSteps(&Action{Kind: ActImage, Title: "Mettre à jour l'image nginx", Image: "nginx", From: "1.27.1", To: "1.27.4", Declared: declared, Deploy: d}, &actAcc{})
	if s := strings.Join(steps, "\n"); strings.Contains(s+cmd, "kubectl -n") || cmd != "argonis bump apply infra --pr" || !strings.Contains(s, noteDeclared) {
		t.Errorf("%q\n%s", cmd, s)
	}
	if s := strings.Join(redeployOn(d, nil, true), "\n"); strings.Contains(s, "set image") {
		t.Errorf("%s", s)
	}
}
