package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Le secondaire qui suit son principal attend l'issue de argonis update et la rapporte : la
// raison d'un échec (écrite par la commande dans --result), ou « rien n'a été installé ».
// Avant, systemd-run rendait la main tout de suite et un échec ne se lisait nulle part.
func TestFollowUpdateReadsOutcome(t *testing.T) {
	dir := t.TempDir()
	// systemd-run factice : écrit dans le fichier --result (son dernier argument) ce que la
	// commande y aurait écrit, et sort avec son code.
	fake := "#!/bin/sh\nfor a; do last=$a; done\n[ -n \"$FAKE_RESULT\" ] && printf '%b\\n' \"$FAKE_RESULT\" > \"$last\"\nexit $FAKE_CODE\n"
	if err := os.WriteFile(filepath.Join(dir, "systemd-run"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	result := filepath.Join(dir, "follow-update")
	follow := followUpdate(result)
	for _, c := range []struct{ result, code, want string }{
		{"error\\nbinaire installé mais redémarrage en échec: exit status 1", "1", "binaire installé mais redémarrage en échec"},
		{"ok\\nArgonis v0.20.0 est déjà à jour.", "0", "rien n'a été installé : Argonis v0.20.0 est déjà à jour."},
		{"", "1", "systemd-run"},
		{"ok\\n", "0", ""},
	} {
		t.Setenv("FAKE_RESULT", c.result)
		t.Setenv("FAKE_CODE", c.code)
		err := follow(context.Background())
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%q : %v, aucune erreur attendue", c.result, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%q : %v, attendu %q", c.result, err, c.want)
		}
	}
}

// argonis update --result écrit son issue, que followUpdate relit.
func TestUpdateResultRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r")
	o, err := parseUpdateArgs([]string{"--result", path})
	if err != nil || o.result != path {
		t.Fatalf("--result : %+v %v", o, err)
	}
	writeUpdateResult(path, errors.New("téléchargement refusé"), "")
	if state, msg := readUpdateResult(path); state != "error" || msg != "téléchargement refusé" {
		t.Errorf("échec : %q %q", state, msg)
	}
	writeUpdateResult(path, nil, "Argonis v0.20.0 est déjà à jour.")
	if state, msg := readUpdateResult(path); state != "ok" || msg != "Argonis v0.20.0 est déjà à jour." {
		t.Errorf("rien à faire : %q %q", state, msg)
	}
}
