package store

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Douze bases Coolify tournent sur une image postgres dont le tag a depuis été déplacé sur une
// image plus récente, déjà téléchargée : le geste est de les redémarrer, pas de retélécharger, et
// son titre ne porte jamais de condensat. Une treizième, déjà sur l'image à jour, a son propre
// geste ; un conteneur lancé par identifiant est à identifier.
func TestTagMovedAsksToRestart(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	coolify := &report.Deploy{Runtime: report.RuntimeDocker, Manager: report.ManagerCoolify}
	var targets []Target
	for i := range 12 {
		name := fmt.Sprintf("db%02d", i)
		targets = append(targets, Target{
			ID: "x/container:" + name, Kind: "container", Name: name,
			Image: "postgres:16-alpine", TagMoved: true, Source: "image:old", Deploy: coolify,
		})
	}
	targets = append(targets,
		Target{ID: "x/container:fresh", Kind: "container", Name: "fresh", Image: "postgres:16-alpine", Source: "image:new", Deploy: coolify},
		Target{ID: "x/container:anon", Kind: "container", Name: "anon", Image: "sha256:b07129cc", Source: "image:anon"})
	must(t, st.SyncTargets(ctx, "x", targets, ""))
	for _, src := range []string{"image:old", "image:new", "image:anon"} {
		must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Alpine:v3.22", Name: "openssl", Version: "3.5.1-r0", Location: "lib/apk/db/installed"}}, ""))
	}
	must(t, st.UpsertVuln(ctx, Vuln{ID: "ALPINE-1", Severity: "CRITICAL", Score: 9.8}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Alpine:v3.22", "openssl", "3.5.1-r0"}, []PkgVuln{{VulnID: "ALPINE-1", Fixed: "3.5.2-r0"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	var moved, fresh, anon *Action
	for i := range plan.Actions {
		a := &plan.Actions[i]
		if strings.Contains(a.Title, "sha256") {
			t.Errorf("titre en condensat : %q", a.Title)
		}
		switch {
		case a.Pulled:
			moved = a
		case strings.HasPrefix(a.Title, "Identifier"):
			anon = a
		case a.Kind == ActImage:
			fresh = a
		}
	}
	if moved == nil || moved.Title != "Redémarrer ces 12 bases : l'image à jour est déjà sur la machine" || len(moved.Targets) != 12 ||
		moved.OnLatest || moved.Command != "" || !strings.Contains(joined(*moved), "« Restart »") || strings.Contains(joined(*moved), "retélécharger l'image") {
		t.Errorf("bases au tag déplacé : %+v", moved)
	}
	if fresh == nil || len(fresh.Targets) != 1 || fresh.Pulled {
		t.Errorf("base déjà à jour : %+v", fresh)
	}
	if anon == nil || anon.Title != "Identifier l'image d'anon" || anon.Command != "" {
		t.Errorf("image sans nom : %+v", anon)
	}
}
