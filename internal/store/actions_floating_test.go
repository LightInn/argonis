package store

import (
	"context"
	"strings"
	"testing"
)

// vaultwarden suit « latest ». Selon ce que la comparaison des condensats a établi, le geste
// disparaît (l'image qui tourne est celle du registre), devient « retélécharger », ou reste
// proposé sans rien affirmer.
func floatingPlan(t *testing.T, digest string, verified []LatestVersion) ActionPlan {
	t.Helper()
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:vw", []Pkg{{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:vw", Kind: "container", Name: "vw", Image: "vaultwarden/server:latest", ImageDigest: digest, Source: "image:vw"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.5.2"}}))
	// La vérification des versions propose toujours la dernière version numérotée d'un tag flottant.
	must(t, st.ReplaceBumps(ctx, "conteneurs", []Bump{{
		ID: "|conteneur|image|vaultwarden/server|", Scope: "conteneurs", File: "conteneur",
		Kind: "image", Name: "vaultwarden/server", Current: "latest", Latest: "1.37.5", Floating: true,
	}}))
	must(t, st.ReplaceLatestVersions(ctx, "conteneurs", verified))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	return plan
}

func TestFloatingTagUpToDateLeavesTheList(t *testing.T) {
	cur := FloatingRef("latest", "sha256:aaa")
	plan := floatingPlan(t, "sha256:aaa", []LatestVersion{{Kind: "image", Name: "vaultwarden/server", Current: cur, Latest: cur}})
	if len(plan.Actions) != 0 || plan.Fixable != 0 || plan.Waiting != 1 {
		t.Errorf("latest déjà retéléchargé : aucun geste attendu, la faille attend l'éditeur : %+v", plan)
	}
}

func TestFloatingTagStaleAsksToPull(t *testing.T) {
	plan := floatingPlan(t, "sha256:aaa", []LatestVersion{{Kind: "image", Name: "vaultwarden/server", Current: FloatingRef("latest", "sha256:aaa"), Latest: FloatingStale("latest")}})
	if len(plan.Actions) != 1 {
		t.Fatalf("un geste attendu : %+v", plan.Actions)
	}
	a := plan.Actions[0]
	if a.VersionCheck != CheckNewer || a.To != "" || !a.Floating || a.Title != "Retélécharger l'image vaultwarden/server:latest" {
		t.Errorf("action : %+v", a)
	}
	if a.Command != "docker pull vaultwarden/server:latest" {
		t.Errorf("commande : %q", a.Command)
	}
	if s := joined(a); !strings.Contains(s, "plus récente que celle qui tourne") || strings.Contains(s, "vous avez latest") || !strings.Contains(s, "1.37.5") {
		t.Errorf("étapes : %s", s)
	}
}

// Sans condensat (secondaire plus ancien) ou sans vérification, rien n'est affirmé : ni « à
// jour », ni « une version plus récente existe (vous avez latest) ».
func TestFloatingTagUnknownClaimsNothing(t *testing.T) {
	for _, digest := range []string{"", "sha256:bbb"} {
		plan := floatingPlan(t, digest, []LatestVersion{{Kind: "image", Name: "vaultwarden/server", Current: FloatingRef("latest", "sha256:aaa"), Latest: FloatingRef("latest", "sha256:aaa")}})
		if len(plan.Actions) != 1 {
			t.Fatalf("condensat %q : un geste attendu : %+v", digest, plan.Actions)
		}
		a := plan.Actions[0]
		if a.VersionCheck != CheckUnknown || a.OnLatest || strings.Contains(joined(a), "version plus récente existe") {
			t.Errorf("condensat %q : %+v / %s", digest, a, joined(a))
		}
	}
}

// Deux conteneurs de la même image « latest », l'un à jour, l'autre en retard : le geste reste,
// quel que soit l'ordre dans lequel leurs constats arrivent.
func TestFloatingTagOneStaleTargetKeepsTheAction(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.ReplacePackages(ctx, "image:vw", []Pkg{{Ecosystem: "Debian:13", Name: "openssl", Version: "3.5.1", Location: "var/lib/dpkg/status"}}, ""))
	must(t, st.SyncTargets(ctx, "vps1", []Target{
		{ID: "vps1/container:a", Kind: "container", Name: "a", Image: "vaultwarden/server:latest", ImageDigest: "sha256:aaa", Source: "image:vw"},
		{ID: "vps1/container:b", Kind: "container", Name: "b", Image: "vaultwarden/server:latest", ImageDigest: "sha256:old", Source: "image:vw"},
	}, ""))
	must(t, st.UpsertVuln(ctx, Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Debian:13", "openssl", "3.5.1"}, []PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.5.2"}}))
	fresh, old := FloatingRef("latest", "sha256:aaa"), FloatingRef("latest", "sha256:old")
	must(t, st.ReplaceLatestVersions(ctx, "conteneurs", []LatestVersion{
		{Kind: "image", Name: "vaultwarden/server", Current: fresh, Latest: fresh},
		{Kind: "image", Name: "vaultwarden/server", Current: old, Latest: FloatingStale("latest")},
	}))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	if len(plan.Actions) != 1 || plan.Actions[0].VersionCheck != CheckNewer || plan.Actions[0].OnLatest {
		t.Fatalf("le conteneur en retard doit garder le geste : %+v", plan)
	}
}
