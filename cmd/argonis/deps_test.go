package main

import (
	"os/exec"
	"strings"
	"testing"
)

// buildTags : les étiquettes de construction du binaire (TAGS du Makefile).
const buildTags = "grpcnotrace"

// Budget de dépendances du binaire. La racine de SCALIBR (et plugin/list) embarque tous ses
// détecteurs, enrichisseurs et lecteurs de secrets : 52 Mo de binaire au lieu de 36. Argonis
// n'en utilise que les extracteurs (internal/inventory/extractors.go). La taille du binaire
// lui-même est vérifiée par tools/perf/measure.sh.
const (
	budgetDeps        = 950 // paquets compilés dans le binaire (870 en décembre 2026)
	budgetScalibrDeps = 140 // dont SCALIBR (380 → 127)
)

// Interdits : la racine et les listes de plugins, et toute famille de plugins hors extracteurs.
// Un paquet utilitaire de ces familles est tiré par les extracteurs eux-mêmes : permis.
// html/template : son exécution (text/template, MethodByName d'un nom variable) garde toutes
// les méthodes exportées du binaire, 5,8 Mo ; le dashboard passe par internal/tmpl, et grpc
// se construit sans golang.org/x/net/trace (buildTags). text/template reste listé, importé
// par github.com/dsoprea/go-logging, mais n'y est jamais exécuté : l'éditeur de liens l'écarte.
// Le budget de taille (tools/perf/budgets.env) échoue si l'exécution d'un gabarit revient.
var forbiddenDeps = []string{
	"html/template",
	"golang.org/x/net/trace",
	"github.com/google/osv-scalibr",             // la racine : tous les plugins
	"github.com/google/osv-scalibr/plugin/list", // idem, par nom
	"github.com/google/osv-scalibr/detector/",
	"github.com/google/osv-scalibr/enricher/",
	"github.com/google/osv-scalibr/annotator/",
	"github.com/google/osv-scalibr/veles/secrets/",
}

var allowedDeps = map[string]bool{
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil": true,
}

func TestDependencyBudget(t *testing.T) {
	if testing.Short() {
		t.Skip("go list : ignoré avec -short")
	}
	out, err := exec.CommandContext(t.Context(), "go", "list", "-tags", buildTags, "-deps", ".").Output()
	if err != nil {
		t.Skipf("go list indisponible : %v", err)
	}
	deps := strings.Fields(string(out))
	scalibr := 0
	for _, d := range deps {
		if strings.HasPrefix(d, "github.com/google/osv-scalibr") {
			scalibr++
		}
		if allowedDeps[d] {
			continue
		}
		for _, f := range forbiddenDeps {
			if d == f || (strings.HasSuffix(f, "/") && strings.HasPrefix(d, f)) {
				t.Errorf("le binaire embarque %s : passer par internal/inventory/extractors.go", d)
			}
		}
	}
	t.Logf("%d paquets, dont %d de SCALIBR", len(deps), scalibr)
	if len(deps) > budgetDeps {
		t.Errorf("%d paquets compilés, budget %d", len(deps), budgetDeps)
	}
	if scalibr > budgetScalibrDeps {
		t.Errorf("%d paquets de SCALIBR, budget %d", scalibr, budgetScalibrDeps)
	}
}
