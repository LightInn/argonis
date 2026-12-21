package store

import (
	"context"
	"fmt"
	"maps"
	"slices"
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

// Des conteneurs sur deux images différentes, connues par leur seul condensat : un geste par image,
// d'identifiant au condensat entier, jamais fusionnés ; le titre nomme les conteneurs, jamais le
// condensat.
func TestUnnamedImagesAreOneActionEach(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	const imgA, imgB = "sha256:aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111", "sha256:bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222"
	must(t, st.SyncTargets(ctx, "x", []Target{
		{ID: "x/container:app-003", Kind: "container", Name: "app-003", Image: imgA, Source: "image:a"},
		{ID: "x/container:app-004", Kind: "container", Name: "app-004", Image: imgA, Source: "image:a"},
		{ID: "x/container:app-006", Kind: "container", Name: "app-006", Image: imgB, Source: "image:b"},
	}, ""))
	for _, src := range []string{"image:a", "image:b"} {
		must(t, st.ReplacePackages(ctx, src, []Pkg{{Ecosystem: "Alpine:v3.22", Name: "openssl", Version: "3.5.1-r0", Location: "lib/apk/db/installed"}}, ""))
	}
	must(t, st.UpsertVuln(ctx, Vuln{ID: "ALPINE-1", Severity: "CRITICAL", Score: 9.8}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Alpine:v3.22", "openssl", "3.5.1-r0"}, []PkgVuln{{VulnID: "ALPINE-1", Fixed: "3.5.2-r0"}}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	byID := map[string]*Action{}
	for i := range plan.Actions {
		a := &plan.Actions[i]
		if strings.Contains(a.Title, "sha256") {
			t.Errorf("titre en condensat : %q", a.Title)
		}
		byID[a.ID] = a
	}
	a, b := byID[ActImage+"|"+imgA], byID[ActImage+"|"+imgB]
	if len(byID) != 2 || a == nil || b == nil {
		t.Fatalf("un geste par image attendu : %v", slices.Collect(maps.Keys(byID)))
	}
	if a.Title != "Identifier l'image d'app-003 et app-004" || len(a.Targets) != 2 || !strings.HasPrefix(a.Steps[0], "Ces 2 conteneurs") {
		t.Errorf("image A : %q %+v %q", a.Title, a.Targets, a.Steps)
	}
	if b.Title != "Identifier l'image d'app-006" || len(b.Targets) != 1 || !strings.HasPrefix(b.Steps[0], "Ce conteneur") {
		t.Errorf("image B : %q %+v", b.Title, b.Targets)
	}
}
