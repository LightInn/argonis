package settings

import (
	"errors"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func backupValues() Values {
	return Values{
		"alerts.min":              "haute",
		"connectors.repos":        "infra=https://github.com/o/infra.git@main",
		"connectors.github_token": "ghp_SECRET-LECTURE",
		"alerts.webhooks":         "https://discord.com/api/webhooks/1/SECRET-HOOK",
	}
}

// Sans destinataire : aucun secret dans le fichier, seulement leurs noms.
func TestExportWithoutSecrets(t *testing.T) {
	out, err := Export(backupValues(), "1.2.3", time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "SECRET") {
		t.Fatalf("secret exporté : %s", s)
	}
	for _, want := range []string{`"format": "argonis-settings/1"`, `"alerts.min": "haute"`, `"connectors.github_token"`, `"omitted_secrets"`} {
		if !strings.Contains(s, want) {
			t.Errorf("manque %s : %s", want, s)
		}
	}

	// Sur un second serveur : les réglages ordinaires remplacent les siens, ses secrets restent.
	cur := Values{"scan.interval": "6h", "connectors.github_token": "ghp_LOCAL"}
	r, err := ReadBackup(out, cur)
	if err != nil {
		t.Fatal(err)
	}
	if r.Change.Set["alerts.min"] != "haute" || r.Secrets != 0 || r.Sealed || len(r.Missing) != 2 {
		t.Fatalf("%+v", r)
	}
	if len(r.Change.Clear) != 1 || r.Change.Clear[0] != "scan.interval" {
		t.Errorf("à l'identique : %v", r.Change.Clear)
	}
	v := Values{}
	for k, val := range cur {
		v[k] = val
	}
	if err := v.change(r.Change); err != nil {
		t.Fatal(err)
	}
	if v["connectors.github_token"] != "ghp_LOCAL" || v["scan.interval"] != "" || v["connectors.repos"] == "" {
		t.Errorf("%v", v)
	}
}

// Avec un destinataire age : les secrets voyagent chiffrés, et la bonne clé seule les ouvre.
func TestExportSecretsSealedWithAge(t *testing.T) {
	id, _ := age.GenerateHybridIdentity()
	other, _ := age.GenerateHybridIdentity()
	out, err := Export(backupValues(), "1.2.3", time.Now(), id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "SECRET") || !strings.Contains(string(out), "BEGIN AGE ENCRYPTED FILE") || strings.Contains(string(out), "omitted_secrets") {
		t.Fatalf("%s", out)
	}
	if r, err := ReadBackup(out, nil); err != nil || !r.Sealed || r.Change.Set["connectors.github_token"] != "" {
		t.Fatalf("sans clé : %+v %v", r, err)
	}
	if _, err := ReadBackup(out, nil, other); err == nil || !strings.Contains(err.Error(), "cette clé n'ouvre pas") {
		t.Fatalf("mauvaise clé : %v", err)
	}
	r, err := ReadBackup(out, nil, id)
	if err != nil {
		t.Fatal(err)
	}
	if r.Secrets != 2 || r.Change.Set["connectors.github_token"] != "ghp_SECRET-LECTURE" || !strings.Contains(r.Change.Set["alerts.webhooks"], "SECRET-HOOK") {
		t.Fatalf("%+v", r)
	}
}

// Un autre fichier, ou une sauvegarde d'une version future, est refusé clairement ; une clé
// inconnue (réglage ajouté depuis) est laissée de côté et nommée.
func TestReadBackupRefusesOtherFiles(t *testing.T) {
	if _, err := ReadBackup([]byte(`{"a":1}`), nil); !errors.Is(err, ErrNotBackup) {
		t.Errorf("%v", err)
	}
	if _, err := ReadBackup([]byte(`{"format":"argonis-settings/2"}`), nil); err == nil || !strings.Contains(err.Error(), "mettez-la à jour") {
		t.Errorf("%v", err)
	}
	r, err := ReadBackup([]byte(`{"format":"argonis-settings/1","settings":{"futur.reglage":"x","alerts.min":"urgent","connectors.github_token":"glissé en clair"}}`), nil)
	if err != nil || len(r.Unknown) != 2 || r.Change.Set["connectors.github_token"] != "" {
		t.Fatalf("%+v %v", r, err)
	}
}
