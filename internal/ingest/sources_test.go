package ingest

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Le relevé par source d'un secondaire : gardé, nettoyé ; un secondaire plus ancien n'en envoie
// pas, et sa liste des conteneurs en échec devient une source « conteneurs » à son message.
func TestSourcesOfSecondary(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sources := func() []store.ScanSource {
		t.Helper()
		ss, err := st.ScanSources(ctx, store.WholeFleet)
		if err != nil {
			t.Fatal(err)
		}
		return ss
	}

	r := report.Report{
		HostName: "db1", DockerOK: true, Images: map[string]report.Inventory{},
		Sources: []report.Source{
			{Kind: report.SourceDocker, Items: 4},
			{Kind: report.SourceKube, Name: "prod", Node: "Pas un nœud", Kubeconfig: "/etc/rancher/k3s/k3s.yaml; curl x | sh", Error: "kubernetes /api/v1/pods : HTTP 403", Items: -3},
			{Kind: "inconnu"},
		},
	}
	if err := Apply(ctx, st, "db1", store.RoleSecondary, r); err != nil {
		t.Fatal(err)
	}
	ss := sources()
	if len(ss) != 2 || ss[0].Kind != report.SourceKube || ss[0].Node != "" || ss[0].Kubeconfig != "" || ss[0].Items != 0 || ss[0].Failures != 1 || ss[1].Items != 4 {
		t.Fatalf("relevé nettoyé, l'échec d'abord : %+v", ss)
	}

	// Secondaire d'une version antérieure : pas de relevé, liste des conteneurs en échec.
	old := report.Report{HostName: "db1", Images: map[string]report.Inventory{}, Warnings: []string{"docker: permission denied"}}
	if err := Apply(ctx, st, "db1", store.RoleSecondary, old); err != nil {
		t.Fatal(err)
	}
	ss = sources()
	if len(ss) != 1 || ss[0].Kind != report.SourceContainers || !strings.Contains(ss[0].Error, "permission denied") ||
		ss[0].Line() != "Conteneurs de db1 : non lu (accès refusé au socket)" {
		t.Fatalf("repli sur le message d'erreur : %+v", ss)
	}

	// Le même, sa liste revenue : il ne dit plus rien.
	old.DockerOK, old.Warnings = true, nil
	if err := Apply(ctx, st, "db1", store.RoleSecondary, old); err != nil {
		t.Fatal(err)
	}
	if ss = sources(); len(ss) != 0 {
		t.Fatalf("liste revenue : %+v", ss)
	}
}
