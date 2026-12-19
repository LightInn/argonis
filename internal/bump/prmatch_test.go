package bump

import "testing"

const patchInfisicalTag = `@@ -17,7 +17,7 @@ spec:
   values:
     infisical:
       image:
         repository: infisical/infisical
-        tag: "v0.167.23"
+        tag: "v0.167.28"
         pullPolicy: IfNotPresent
       replicaCount: 1`

const patchInfisicalChart = `@@ -8,7 +8,7 @@ spec:
   chart:
     spec:
       chart: infisical-standalone
-      version: "1.12.13"
+      version: "1.12.18"
       sourceRef:
         kind: HelmRepository
         name: infisical-helm-charts`

func TestParsePatchInfisicalTag(t *testing.T) {
	cs := ParsePatch("flux/tooling/apps/infisical/helmrelease.yaml", patchInfisicalTag)
	if len(cs) != 1 || cs[0].Old != "v0.167.23" || cs[0].New != "v0.167.28" || cs[0].File != "flux/tooling/apps/infisical/helmrelease.yaml" ||
		!contains(cs[0].Context, "infisical/infisical") {
		t.Fatalf("%+v", cs)
	}
}

func TestParsePatchChartVersion(t *testing.T) {
	cs := ParsePatch("h.yaml", patchInfisicalChart)
	if len(cs) != 1 || cs[0].Old != "1.12.13" || cs[0].New != "1.12.18" || !contains(cs[0].Context, "infisical-standalone") {
		t.Fatalf("%+v", cs)
	}
}

func TestParsePatchImageReferenceAndGroup(t *testing.T) {
	p := `@@ -10,3 +10,3 @@
-          image: harbor.example.fr/proxy/redis:7.2.4
+          image: harbor.example.fr/proxy/redis:7.2.5
@@ -40,4 +40,4 @@
   name: reloader
-  version = "~> 5.29"
+  version = "~> 5.30"
-      tag: 1.25
-      other: x
+      tag: 1.26
+      other: y`
	cs := ParsePatch("a.yaml", p)
	if len(cs) != 4 {
		t.Fatalf("%d changements : %+v", len(cs), cs)
	}
	if cs[0].Old != "7.2.4" || cs[0].New != "7.2.5" || cs[1].Old != "5.29" || cs[1].New != "5.30" || cs[2].Old != "1.25" || cs[3].Old != "x" {
		t.Fatalf("%+v", cs)
	}
}

func TestMatchesRequiresNameAndFile(t *testing.T) {
	cs := ParsePatch("a.yaml", patchInfisicalTag)
	c := cs[0]
	dep := Dep{Kind: KindImage, Name: "infisical/infisical", Current: "v0.167.23", File: "a.yaml"}
	if !Matches(c, dep) {
		t.Fatal("la bonne dépendance doit correspondre")
	}
	other := dep
	other.File = "b.yaml"
	if Matches(c, other) {
		t.Error("autre fichier : pas de correspondance")
	}
	other = dep
	other.Name = "grafana/loki"
	if Matches(c, other) {
		t.Error("autre image de même version : pas de correspondance")
	}
	other = dep
	other.Current = "v0.167.20"
	if Matches(c, other) {
		t.Error("autre version actuelle : pas de correspondance")
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// Final #5 : le nom doit être celui de la ligne modifiée, pas n'importe quel mot du hunk.
func TestMatchesIgnoresSiblingEntries(t *testing.T) {
	patch := `@@ -3,8 +3,8 @@
 images:
   - name: ghcr.io/org/api
     newName: ghcr.io/org/api
-    newTag: 1.4.0
+    newTag: 1.5.0
   - name: ghcr.io/org/worker
     newName: ghcr.io/org/worker
     newTag: 1.4.0`
	c := ParsePatch("k.yaml", patch)
	if len(c) != 1 {
		t.Fatalf("%+v", c)
	}
	api := Dep{Kind: KindImage, Name: "ghcr.io/org/api", Current: "1.4.0", File: "k.yaml"}
	worker := Dep{Kind: KindImage, Name: "ghcr.io/org/worker", Current: "1.4.0", File: "k.yaml"}
	if !Matches(c[0], api) || Matches(c[0], worker) {
		t.Errorf("api doit correspondre, pas worker : %+v", c[0])
	}
	app := Dep{Kind: KindImage, Name: "app", Current: "1.4.0", File: "k.yaml"}
	c2 := ParsePatch("k.yaml", "@@ -1,3 +1,3 @@\n apiVersion: v1\n-  version: 1.4.0\n+  version: 1.5.0")
	if len(c2) > 0 && Matches(c2[0], app) {
		t.Error("« app » ne doit pas correspondre à apiVersion")
	}
}
