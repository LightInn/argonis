package store

import (
	"context"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/scanerr"
)

// Des images jamais lues : un geste d'entretien par registre et par cause, avec la marche à
// suivre ; l'Aperçu les compte. Une image déjà lue qui échoue garde son inventaire et ne compte pas.
func TestUnreadActions(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	denied := scanerr.ErrDenied.Error() + " : refus d'accès de harbor.exemple.fr : aucun identifiant accepté"
	kube := &report.Deploy{Runtime: report.RuntimeKube, Cluster: "prod", Namespace: "boutique", Workload: "Deployment/web"}
	must(t, st.ReplacePackages(ctx, "image:web", nil, denied))
	must(t, st.ReplacePackages(ctx, "image:api", nil, denied))
	// Une version précédente : le même refus, sans repère.
	must(t, st.ReplacePackages(ctx, "image:worker", nil, "refus d'accès de harbor.exemple.fr : aucun identifiant accepté pour harbor.exemple.fr/boutique/worker"))
	must(t, st.ReplacePackages(ctx, "image:gros", nil, "analyse abandonnée après 20m0s (image trop lourde pour la mémoire allouée au service, ou export bloqué)"))
	// Déjà lue, puis en échec : son inventaire reste, elle est lue.
	must(t, st.ReplacePackages(ctx, "image:lue", []Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(t, st.ReplacePackages(ctx, "image:lue", nil, denied))
	must(t, st.SyncTargets(ctx, "n1", []Target{
		{ID: "n1/web-1", Kind: KindContainer, Name: "web-1", Image: "harbor.exemple.fr/boutique/web:2.1", Source: "image:web", State: "running", Project: "boutique", Deploy: kube},
		{ID: "n1/web-2", Kind: KindContainer, Name: "web-2", Image: "harbor.exemple.fr/boutique/web:2.1", Source: "image:web", State: "running", Project: "boutique", Deploy: kube},
		{ID: "n1/api", Kind: KindContainer, Name: "api", Image: "harbor.exemple.fr/boutique/api:5", Source: "image:api", State: "running", Project: "boutique", Deploy: kube},
		{ID: "n1/worker", Kind: KindContainer, Name: "worker", Image: "harbor.exemple.fr/boutique/worker:5", Source: "image:worker", State: "running", Project: "boutique", Deploy: kube},
		{ID: "n1/gros", Kind: KindContainer, Name: "gros", Image: "ollama/ollama:0.5", Source: "image:gros", State: "running", Project: "ia"},
		{ID: "n1/lue", Kind: KindContainer, Name: "lue", Image: "harbor.exemple.fr/boutique/lue:1", Source: "image:lue", State: "running", Project: "boutique", Deploy: kube},
	}, KindContainer))

	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	cov := byKind(plan, ActUnread)
	if len(cov) != 2 {
		t.Fatalf("un geste par registre et par cause : %+v", cov)
	}
	var harbor, gros Action
	for _, a := range cov {
		if a.Unread.Registry == "harbor.exemple.fr" {
			harbor = a
		} else {
			gros = a
		}
	}
	if harbor.Title != "3 images de harbor.exemple.fr non analysées : accès refusé" || len(harbor.Targets) != 4 || harbor.Fixes != 0 || harbor.Relevant != 0 || harbor.Urgent {
		t.Errorf("harbor : %q, %d cibles, %d failles, urgent %v", harbor.Title, len(harbor.Targets), harbor.Fixes, harbor.Urgent)
	}
	if !strings.Contains(harbor.Command, "/etc/rancher/k3s/registries.yaml") || !strings.Contains(harbor.Command, `"harbor.exemple.fr":`) {
		t.Errorf("commande : %q", harbor.Command)
	}
	if s := strings.Join(harbor.Steps, "\n"); !strings.Contains(s, "compte robot Harbor") || !strings.Contains(s, "rbac.pullSecrets") || !strings.Contains(s, "inconnues, pas absentes") || strings.Contains(s, "/lue:1") {
		t.Errorf("étapes : %s", s)
	}
	if gros.Title != "1 image non analysée sur n1 : délai dépassé" || !strings.Contains(gros.Command, "MemoryMax") {
		t.Errorf("délai : %q, %q", gros.Title, gros.Command)
	}
	if plan.Maintenance() != 2 || plan.Useful() != 0 {
		t.Errorf("entretien : %d, utiles : %d", plan.Maintenance(), plan.Useful())
	}
	// Le filtre par projet garde le geste qui touche ses cibles.
	p, err := st.Actions(ctx, "boutique", "")
	must(t, err)
	if len(byKind(p, ActUnread)) != 1 {
		t.Errorf("projet boutique : %+v", byKind(p, ActUnread))
	}

	ov, err := st.Overview(ctx)
	must(t, err)
	if n := ov.Unread(); n != 5 {
		t.Errorf("cibles non lues : %d, attendu 5", n)
	}
}

// Le registre d'une image : son hôte, ou docker.io.
func TestRegistryOf(t *testing.T) {
	for img, want := range map[string]string{
		"harbor.exemple.fr/a/b:1": "harbor.exemple.fr", "localhost:5000/app": "localhost:5000", "localhost/app": "localhost",
		"nginx:1.27": "docker.io", "bitnami/redis:7": "docker.io", "ghcr.io/moi/app@sha256:ab": "ghcr.io",
	} {
		if got := registryOf(img); got != want {
			t.Errorf("%s : %s", img, got)
		}
	}
}
