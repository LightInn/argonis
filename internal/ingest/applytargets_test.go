package ingest

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
	"github.com/LightInn/argonis/internal/store"
)

// hostFacts : ce que la base garde de l'hôte hors de ses paquets, lu directement dans les tables.
type hostFacts struct {
	services, listen, updates             int
	tool, addresses, cloud, engine, state string
	present                               bool
}

func readHostFacts(t *testing.T, db *sql.DB, host string) hostFacts {
	t.Helper()
	var f hostFacts
	for q, dst := range map[string]*int{
		`SELECT count(*) FROM services WHERE target_id = ?`:     &f.services,
		`SELECT count(*) FROM host_listen WHERE target_id = ?`:  &f.listen,
		`SELECT count(*) FROM host_updates WHERE target_id = ?`: &f.updates,
	} {
		if err := db.QueryRowContext(t.Context(), q, host).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.QueryRowContext(t.Context(), `SELECT tool FROM host_updates WHERE target_id = ?`, host).Scan(&f.tool)
	if err := db.QueryRowContext(t.Context(), `SELECT addresses, cloud, container_engine, state, present FROM targets WHERE id = ?`, host).
		Scan(&f.addresses, &f.cloud, &f.engine, &f.state, &f.present); err != nil {
		t.Fatal(err)
	}
	return f
}

// Revérifier un conteneur ne relit pas l'hôte (NoHost) : ses services, son relevé d'écoute,
// ses mises à jour automatiques et les faits de sa cible (adresses, cloud, moteur) restent
// ceux du dernier inventaire complet. ReplaceAutoUpdates(nil) effacerait la ligne de l'hôte.
func TestApplyTargetsKeepsHostFacts(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "a.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	full := report.Report{
		HostName: "srv",
		Host:     report.Inventory{Packages: []report.Package{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}},
		DockerOK: true,
		Services: []report.Service{{
			Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15",
			Ecosystem: "Debian:12", State: "running", Listen: []string{"0.0.0.0:5432"},
		}},
		HostListen:      &report.Listen{Complete: true, Sources: []string{"postgresql-15"}},
		AutoUpdates:     &report.AutoUpdates{Tool: report.AutoAPT, Enabled: true},
		Addresses:       []string{"203.0.113.7", "10.0.0.2"},
		Cloud:           services.CloudAWS,
		ContainerEngine: services.EngineDocker,
		Containers: []report.Container{
			{Name: "blog", Image: "ghcr.io/lightinn/blog:1", ImageID: "sha256:a", State: "running"},
			{Name: "proxy", Image: "traefik:v3", ImageID: "sha256:p", State: "running"},
		},
		Images: map[string]report.Inventory{"sha256:a": {}, "sha256:p": {}},
	}
	if err := Apply(ctx, st, "srv", "primary", full); err != nil {
		t.Fatal(err)
	}
	host := TargetID("srv", store.KindHost, "")
	before := readHostFacts(t, db, host)
	if before.services != 1 || before.listen != 1 || before.updates != 1 || before.cloud != services.CloudAWS ||
		before.engine != services.EngineDocker || before.addresses == "" || !before.present {
		t.Fatalf("inventaire complet mal enregistré : %+v", before)
	}

	// Revérification du blog seul, redéployé sur une autre image : rapport sans hôte.
	only := report.Report{
		HostName: "srv", NoHost: true, DockerOK: true,
		Containers: []report.Container{{Name: "blog", Image: "ghcr.io/lightinn/blog:2", ImageID: "sha256:b", State: "running"}},
		Images:     map[string]report.Inventory{"sha256:b": {}},
	}
	blog := TargetID("srv", store.KindContainer, "blog")
	if err := ApplyTargets(ctx, st, "srv", only, []string{blog}); err != nil {
		t.Fatal(err)
	}
	if after := readHostFacts(t, db, host); after != before {
		t.Fatalf("faits de l'hôte changés par la revérification d'un conteneur :\navant %+v\naprès %+v", before, after)
	}
	var image string
	var present bool
	if err := db.QueryRowContext(t.Context(), `SELECT image, present FROM targets WHERE id = ?`, blog).Scan(&image, &present); err != nil ||
		image != "ghcr.io/lightinn/blog:2" || !present {
		t.Fatalf("blog relu : %q %v %v", image, present, err)
	}
	if err := db.QueryRowContext(t.Context(), `SELECT present FROM targets WHERE id = ?`, TargetID("srv", store.KindContainer, "proxy")).Scan(&present); err != nil || !present {
		t.Fatalf("le proxy, hors du geste, doit rester présent : %v %v", present, err)
	}
}
