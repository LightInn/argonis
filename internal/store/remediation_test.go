package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestGuessRole(t *testing.T) {
	for _, c := range []struct{ kind, image, name, want string }{
		{"host", "", "vps1", RoleInfra},
		{"container", "traefik:v3", "coolify-proxy", RoleProxy},
		{"container", "postgres:16-alpine", "db", RoleDatabase},
		{"container", "redis:7", "cache", RoleCache},
		{"container", "ghcr.io/moi/blog:1", "blog-worker", RoleWorker},
		{"container", "ghcr.io/moi/blog:1", "blog", RoleApp},
	} {
		if got := GuessRole(c.kind, c.image, c.name); got != c.want {
			t.Errorf("%s %s : %s, attendu %s", c.image, c.name, got, c.want)
		}
	}
}

func TestWorkaround(t *testing.T) {
	d := "### Impact\nBad things.\n\n### Workarounds\nDisable the `foo` option in the config.\n\n### References\n- x"
	if got := Workaround(d); got != "Disable the `foo` option in the config." {
		t.Errorf("contournement : %q", got)
	}
	if got := Workaround("### Workarounds\nThere are no known workarounds.\n"); got != "" {
		t.Errorf("absence de contournement prise pour un contournement : %q", got)
	}
}

func remedy(rs []Remedy, kind string) Remedy {
	for _, r := range rs {
		if r.Kind == kind {
			return r
		}
	}
	return Remedy{}
}

func recommended(rs []Remedy) string {
	n, k := 0, ""
	for _, r := range rs {
		if r.Recommended {
			n++
			k = r.Kind
		}
	}
	if n != 1 {
		return "plusieurs"
	}
	return k
}

func TestStageAndRemedies(t *testing.T) {
	own := Finding{FindingTarget: &FindingTarget{Kind: "container", Origin: OriginOwn, Role: RoleApp}, FindingVuln: &FindingVuln{}, FindingPackage: &FindingPackage{Package: "vite", Version: "5.0"}, Fixed: "5.1", Relevance: "relevant"}
	if own.Stage() != StageAvailable {
		t.Errorf("étape : %s", own.Stage())
	}
	if r := own.Remedies(""); recommended(r) != FixUpdate || !remedy(r, FixUpdate).Possible {
		t.Errorf("mise à jour non conseillée : %+v", r)
	}
	used := own
	used.Origin = OriginUsed
	if used.Stage() != StageUpstream {
		t.Errorf("image tierce : %s", used.Stage())
	}
	// Aucun correctif, exposée, exploitée : réduire l'exposition d'abord, ne pas reporter.
	hot := Finding{FindingTarget: &FindingTarget{Kind: "container", Origin: OriginOwn, Exposed: true, Role: RoleApp}, FindingVuln: &FindingVuln{KEV: true}, FindingPackage: &FindingPackage{Package: "x", Version: "1"}, Relevance: "relevant"}
	if hot.Stage() != StageExposed {
		t.Errorf("étape : %s", hot.Stage())
	}
	r := hot.Remedies("### Workarounds\nSet `x.safe = true`.\n")
	if recommended(r) != FixReduce || remedy(r, FixPostpone).Possible || !remedy(r, FixWorkaround).Possible {
		t.Errorf("faille exploitée : %+v", r)
	}
	// Coupure déclarée : couper devient possible ; base de données sans coupure : non.
	hot.Outage = OutageHours
	if !remedy(hot.Remedies(""), FixCut).Possible {
		t.Error("coupure tolérée ignorée")
	}
	db := hot
	db.Role, db.Outage = RoleDatabase, ""
	if remedy(db.Remedies(""), FixCut).Possible {
		t.Error("couper une base de données sans coupure déclarée")
	}
	noise := own
	noise.Relevance = "unused"
	if recommended(noise.Remedies("")) != FixNotAffect {
		t.Error("bruit : « non concerné » non conseillé")
	}
}

func TestSetTopology(t *testing.T) {
	ctx := context.Background()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.SyncTargets(ctx, "vps1", []Target{{ID: "vps1/container:db", Kind: "container", Name: "db", Image: "postgres:16", Source: "image:pg"}}, ""); err != nil {
		t.Fatal(err)
	}
	tp, err := st.TopologyOf(ctx, "vps1/container:db")
	if err != nil || tp.Role != RoleDatabase || tp.RoleSet != "" {
		t.Fatalf("rôle deviné : %+v %v", tp, err)
	}
	if err := st.SetTopology(ctx, "vps1/container:db", RoleCache, OutageMinutes); err != nil {
		t.Fatal(err)
	}
	if tp, _ = st.TopologyOf(ctx, "vps1/container:db"); tp.Role != RoleCache || tp.Outage != OutageMinutes {
		t.Errorf("topologie : %+v", tp)
	}
	if err := st.SetTopology(ctx, "vps1/container:db", "bidon", ""); err == nil {
		t.Error("rôle inconnu accepté")
	}
}
