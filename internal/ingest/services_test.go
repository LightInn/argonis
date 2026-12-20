package ingest

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// Un secondaire envoie ses services dans son rapport : le principal les enregistre, recalcule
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
			{Name: "postgresql", Version: "15.4", Package: "postgresql-15", Source: "postgresql-15", Ecosystem: "Debian:12", State: "running", Listen: listen},
			{Name: "redis", Version: "7.0.15", State: "<script>"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report // tel que le principal le reçoit
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, st, "db2", "secondary", r); err != nil {
		t.Fatal(err)
	}
	hs, err := st.HostServices(ctx, "db2/host")
	if err != nil || len(hs) != 2 {
		t.Fatalf("services : %+v, %v", hs, err)
	}
	if pg := hs[0]; pg.Name != "postgresql" || !pg.Public || len(pg.Listen) != report.MaxServiceListen || pg.State != "running" {
		t.Errorf("PostgreSQL : %+v", pg)
	}
	if hs[1].State != "" {
		t.Errorf("état invalide gardé : %q", hs[1].State)
	}

	r.Host = report.Inventory{Error: "dpkg illisible"}
	r.Services = nil
	if err := Apply(ctx, st, "db2", "secondary", r); err != nil {
		t.Fatal(err)
	}
	if hs, _ := st.HostServices(ctx, "db2/host"); len(hs) != 2 {
		t.Errorf("services perdus après un inventaire en échec : %+v", hs)
	}
}
