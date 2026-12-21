package main

import (
	"testing"

	"github.com/LightInn/argonis/internal/config"
)

// Avec une destination dédiée au rapport, les destinations réservées à un dossier gardent le
// rapport de leur dossier ; les destinations générales des alertes ne le reçoivent plus.
func TestReportConfigKeepsFolderHooks(t *testing.T) {
	cfg := config.Config{
		Webhooks:      "https://general.example/a https://client-a.example/h dossier=client-a",
		ReportWebhook: "https://ntfy.sh/rapport",
	}
	rc, err := reportConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range rc.Hooks {
		got = append(got, h.String())
	}
	if len(got) != 2 || rc.Hooks[0].URL != "https://ntfy.sh/rapport" || rc.Hooks[0].Folder != "" || rc.Hooks[1].Folder != "client-a" {
		t.Fatalf("destinations du rapport : %q", got)
	}
	// Sans destination dédiée : toutes celles des alertes, réservées comprises.
	cfg.ReportWebhook = ""
	if rc, err = reportConfig(cfg); err != nil || len(rc.Hooks) != 2 || rc.Hooks[0].Folder != "" {
		t.Fatalf("sans destination dédiée : %+v, %v", rc.Hooks, err)
	}
}
