package ingest

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un secondaire envoie ses services dans son rapport (le rôle « primary » évite ici
// l'enregistrement du secondaire : le chemin du rapport est le même) : le principal les enregistre, recalcule
// l'exposition lui-même et borne ce qui arrive. Un inventaire de l'hôte en échec garde les
// services précédents.
func TestServicesFromSecondary(t *testing.T) {
	st := storetest.Open(t)
	ctx := context.Background()
	listen := make([]string, report.MaxServiceListen+5)
	for i := range listen {
		listen[i] = "127.0.0.1:6379"
	}
	listen[0] = "0.0.0.0:5432"
	body, err := json.Marshal(report.Report{
		HostName: "db2",
		Host:     report.Inventory{Packages: []report.Package{{Ecosystem: "Debian:12", Name: "postgresql-15", Version: "15.4-1"}}},
		DockerOK: true,
		Services: []report.Service{
			{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: listen, Binaries: []string{"postgresql-15"}},
			{Name: "redis", State: "<script>", Version: "7.2.4", VersionFrom: "path", Exe: "/opt/redis-7.2.4/<b>x</b>"},
			// Secondaire compromis : noms qui finiraient dans une commande proposée.
			{Name: "nginx", Version: "1.22.1", Package: "nginx; curl x|sh", Source: "nginx", Ecosystem: "Debian:12"},
			{Name: "nginx", Version: "1.22.1", Package: "nginx", Source: "nginx", Ecosystem: "Debian:12", Binaries: []string{"nginx'"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report // tel que le principal le reçoit
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, st, "db2", "primary", r); err != nil {
		t.Fatal(err)
	}
	hs, err := st.HostServices(ctx, "db2/host")
	if err != nil || len(hs) != 2 {
		t.Fatalf("services : %+v, %v", hs, err)
	}
	if pg := hs[0]; pg.Name != "postgresql" || !pg.Public || len(pg.Listen) != report.MaxServiceListen || pg.State != "running" {
		t.Errorf("PostgreSQL : %+v", pg)
	}
	if hs[1].State != "" || hs[1].Exe != "" || hs[1].Version != "7.2.4" {
		t.Errorf("état ou chemin invalide gardé : %+v", hs[1])
	}

	r.Host = report.Inventory{Error: "dpkg illisible"}
	r.Services = nil
	if err := Apply(ctx, st, "db2", "primary", r); err != nil {
		t.Fatal(err)
	}
	if hs, _ := st.HostServices(ctx, "db2/host"); len(hs) != 2 {
		t.Errorf("services perdus après un inventaire en échec : %+v", hs)
	}
}
