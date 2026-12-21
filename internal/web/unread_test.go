package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Rien à corriger, mais une image jamais lue : l'Aperçu ne dit pas « rien à faire », il compte
// la cible non lue à côté du verdict et mène au geste qui dit pourquoi.
func TestOverviewSaysUnread(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:ok", []store.Pkg{{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/ok", Kind: store.KindContainer, Name: "ok", Image: "nginx:1.27", Source: "image:ok", State: "running"},
	}, ""))
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/", nil)
	if !strings.Contains(b, "Rien à faire") || strings.Contains(b, "non lue") {
		t.Fatalf("tout est lu : verdict calme attendu")
	}

	must(st.ReplacePackages(ctx, "image:prive", nil, "accès refusé par le registre : refus d'accès de harbor.exemple.fr"))
	must(st.SyncTargets(ctx, "vps1", []store.Target{
		{ID: "vps1/ok", Kind: store.KindContainer, Name: "ok", Image: "nginx:1.27", Source: "image:ok", State: "running"},
		{ID: "vps1/prive", Kind: store.KindContainer, Name: "prive", Image: "harbor.exemple.fr/moi/app:1", Source: "image:prive", State: "running"},
	}, ""))
	_, b, _ = get(t, h, "GET", "/", nil)
	if strings.Contains(b, "Rien à faire") || !strings.Contains(b, "dans ce qui a été lu") {
		t.Error("une cible non lue : jamais « rien à faire »")
	}
	if !strings.Contains(b, `class="hero-unread"`) || !strings.Contains(b, "1 cible non lue") || !strings.Contains(b, `href="/correctifs?kind=unread"`) {
		t.Errorf("la cible non lue est dite à côté du verdict")
	}
	// Un signal d'intrusion grave prend le titre : sa phrase sur les failles garde la réserve.
	if _, err := st.RecordIntrusion(ctx, "vps1", map[string]bool{"comptes": true}, []store.IntrusionObs{
		{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, b, _ = get(t, h, "GET", "/", nil)
	if !strings.Contains(b, "Les failles ensuite, plus bas : rien à corriger dans ce qui a été lu.") {
		t.Error("sous un signal grave, une cible non lue : jamais « rien à corriger » tout court")
	}
	if _, err := st.RecordIntrusion(ctx, "vps1", map[string]bool{"comptes": true}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, b, _ = get(t, h, "GET", "/correctifs?kind=unread", nil)
	if !strings.Contains(b, "1 image de harbor.exemple.fr non analysée : accès refusé") || !strings.Contains(b, "cibles non lues") {
		t.Errorf("À faire, filtré sur la couverture : le geste manque")
	}
}

// Une source entière muette ne laisse aucune cible : l'Aperçu garde sa réserve et la nomme, et
// pendant la première analyse, le bloc d'état montre ce que chaque source a déjà donné.
func TestOverviewNamesUnreadSource(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// Première analyse : rien encore, mais Docker déjà listé et le cluster refusé.
	id, err := st.StartScan(ctx, "full")
	must(err)
	must(st.ReplaceScanSources(ctx, "srv-a", report.RuntimeSourceKinds, []report.Source{
		{Kind: report.SourceDocker, Items: 31},
		{Kind: report.SourceKube, Name: "prod", Error: "kubernetes /api/v1/pods : HTTP 403"},
	}, false))
	_, b, _ := get(t, h, "GET", "/", nil)
	if strings.Contains(b, "quelques minutes") || !strings.Contains(b, "au fil de l'eau") {
		t.Error("première analyse : le relevé remplace « dans quelques minutes »")
	}
	for _, want := range []string{`class="run-sources"`, "Docker de srv-a : 31 conteneurs", "Kubernetes du cluster prod : non lu (403 sur /api/v1/pods)"} {
		if !strings.Contains(b, want) {
			t.Errorf("relevé au fil de l'eau : %q absent", want)
		}
	}
	_, b, _ = get(t, h, "GET", "/status?was=busy", nil)
	if !strings.Contains(b, "Docker de srv-a : 31 conteneurs") {
		t.Error("le bloc d'état rafraîchi garde le relevé")
	}

	// Fin de l'analyse : une cible lue, rien à corriger, le cluster toujours muet.
	must(st.ReplacePackages(ctx, "image:ok", []store.Pkg{{Ecosystem: "npm", Name: "left-pad", Version: "1.3.0"}}, ""))
	must(st.SyncTargets(ctx, "srv-a", []store.Target{
		{ID: "srv-a/ok", Kind: store.KindContainer, Name: "ok", Image: "nginx:1.27", Source: "image:ok", State: "running"},
	}, ""))
	must(st.FinishScan(ctx, id, "ok", ""))
	_, b, _ = get(t, h, "GET", "/", nil)
	if strings.Contains(b, "Rien à faire") || !strings.Contains(b, "dans ce qui a été lu") {
		t.Error("une source non lue : jamais « rien à faire »")
	}
	if !strings.Contains(b, "<b>Kubernetes du cluster prod</b></a> non lu") || strings.Contains(b, "Docker de srv-a</b>") {
		t.Error("la réserve nomme la source muette, et elle seule")
	}
	if strings.Contains(b, `class="run-sources"`) {
		t.Error("hors première analyse, le relevé ne s'affiche pas")
	}
	_, b, _ = get(t, h, "GET", "/correctifs?kind=unread", nil)
	if !strings.Contains(b, "Kubernetes du cluster prod non lu à la dernière analyse : 403 sur /api/v1/pods") {
		t.Error("À faire : le geste de la source manque")
	}
}
