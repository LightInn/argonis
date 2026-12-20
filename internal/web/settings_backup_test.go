package web

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/settings"
)

func uploadBackup(t *testing.T, h http.Handler, data string, htmx bool) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("backup", "argonis-reglages.json")
	_, _ = fw.Write([]byte(data))
	_ = mw.Close()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/parametres/sauvegarde", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if htmx {
		req.Header.Set("HX-Request", "true")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// La sauvegarde du dashboard : téléchargée sans secret, restaurée sur un autre serveur
// en gardant les secrets de celui-ci.
func TestSettingsBackupFromTheDashboard(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"alerts.min": "haute", "connectors.github_token": "ghp_TOP-SECRET"}}); err != nil {
		t.Fatal(err)
	}
	_, b, _ := get(t, h, "GET", "/parametres?tab=updates", nil)
	if !strings.Contains(b, `href="/parametres/sauvegarde" download`) || !strings.Contains(b, `hx-encoding="multipart/form-data"`) {
		t.Fatal("la carte de sauvegarde manque")
	}
	code, file, hdr := get(t, h, "GET", "/parametres/sauvegarde", nil)
	if code != 200 || strings.Contains(file, "ghp_TOP-SECRET") || !strings.Contains(file, `"alerts.min": "haute"`) || !strings.Contains(hdr.Get("Content-Disposition"), "attachment") {
		t.Fatalf("%d %v %s", code, hdr, file)
	}

	// Sur le même serveur, d'autres réglages entre-temps : la sauvegarde les remplace, le jeton reste.
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"alerts.min": "moyenne", "scan.interval": "6h"}}); err != nil {
		t.Fatal(err)
	}
	if w := uploadBackup(t, h, file, false); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	w := uploadBackup(t, h, file, true)
	if !strings.Contains(w.Body.String(), "Sauvegarde restaurée : 1 réglage") || !strings.Contains(w.Body.String(), "Secrets à saisir : GitHub : jeton (lecture)") {
		t.Fatalf("%s", w.Body.String())
	}
	v, _ := settings.Load(ctx, st)
	if v["alerts.min"] != "haute" || v["scan.interval"] != "" || v["connectors.github_token"] != "ghp_TOP-SECRET" {
		t.Errorf("%v", v)
	}
	if w := uploadBackup(t, h, `{"bonjour":1}`, true); !strings.Contains(w.Body.String(), "n&#39;est pas une sauvegarde") {
		t.Errorf("autre fichier : %s", w.Body.String())
	}
}
