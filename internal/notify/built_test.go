package notify

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// builtFleet : un parc existant, avant la mise à jour qui reconnaît les images construites sur la
// machine. Une application docker compose (build: .), sans dépôt Coolify ni registre, publiée sur
// Internet : 20 failles critiques corrigées de ses dépendances npm, ni exploitées ni à EPSS élevé
// (rangées en bruit tant que l'image passe pour « utilisée telle quelle »), et une exploitée
// (KEV), déjà en avant et déjà alertée. built dit si le collecteur la reconnaît (après la mise à jour).
func builtFleet(e *noiseEnv, built bool) {
	ctx := context.Background()
	var pkgs []store.Pkg
	for i := range 21 {
		name, vuln := fmt.Sprintf("dep%02d", i), fmt.Sprintf("GHSA-app-%02d", i)
		pkgs = append(pkgs, store.Pkg{Ecosystem: "npm", Name: name, Version: "1.0.0"})
		e.must(e.st.UpsertVuln(ctx, store.Vuln{ID: vuln, Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-" + vuln}}))
		e.must(e.st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: name, Version: "1.0.0"}, []store.PkgVuln{{VulnID: vuln, Fixed: "1.0.1"}}))
	}
	e.must(e.st.ReplaceKEV(ctx, []intel.KEV{{CVE: "CVE-GHSA-app-20"}}))
	e.must(e.st.ReplacePackages(ctx, "image:app", pkgs, ""))
	e.must(e.st.SyncTargets(ctx, "vps1", []store.Target{{
		ID: "vps1/container:app-web-1", Kind: "container", Name: "app-web-1", Image: "app-web", Source: "image:app",
		PublicPorts: []string{"0.0.0.0:443->443/tcp"}, Own: built, Built: built,
	}}, ""))
}

// relevantOf : les failles en avant (pertinentes) de l'application.
func relevantOf(e *noiseEnv) int {
	fs, err := e.st.Findings(context.Background(), store.FindingFilter{Relevance: relevance.Relevant, Limit: 1000})
	e.must(err)
	return len(fs)
}

// À la mise à jour, l'image construite sur la machine devient « développée par vous » : les 20
// failles de ses dépendances sortent du bruit et entrent dans À faire, mais aucune n'est urgente
// (CVSS × 4 + exposition, sans exploitation connue) : aucune alerte ne part au seuil par défaut.
// Au seuil « moyenne », elles partent groupées par geste, en un seul message : pas de rafale.
func TestBuiltImageAtUpgradeSendsNoBurst(t *testing.T) {
	for _, c := range []struct {
		min  string
		want int // messages après la mise à jour
	}{{"", 0}, {store.PriorityMedium, 1}} {
		e := newNoiseEnv(t)
		e.n.Min = c.min
		builtFleet(e, false)
		before := relevantOf(e)
		e.must(e.n.Run(context.Background()))
		if e.calls != 1 {
			t.Fatalf("seuil %q, avant la mise à jour : %d message(s), 1 attendu (la faille exploitée)", c.min, e.calls)
		}
		e.calls = 0
		e.now = e.now.Add(25 * time.Hour) // hors de la fenêtre d'un message par jour
		builtFleet(e, true)
		if after := relevantOf(e); before != 1 || after != 21 {
			t.Fatalf("seuil %q : %d puis %d failles en avant, 1 puis 21 attendues", c.min, before, after)
		}
		e.must(e.n.Run(context.Background()))
		if e.calls != c.want {
			t.Errorf("seuil %q, après la mise à jour : %d message(s), %d attendu(s)", c.min, e.calls, c.want)
		}
	}
}
