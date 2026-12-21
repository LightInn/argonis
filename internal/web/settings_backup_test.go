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
	if _, err := settings.Save(ctx, st, srv.Fallback, settings.Change{Set: map[string]string{"alerts.min": "moyenne", "scan.interval": "6h", "fleet.folders": "client-a=project:perso*"}}); err != nil {
		t.Fatal(err)
	}
	if w := uploadBackup(t, h, file, false); w.Code != http.StatusForbidden {
		t.Errorf("sans HX-Request : %d", w.Code)
	}
	w := uploadBackup(t, h, file, true)
	if !strings.Contains(w.Body.String(), "Sauvegarde restaurée : 1 réglage") || !strings.Contains(w.Body.String(), "Secrets à saisir : GitHub : jeton (lecture)") ||
		!strings.Contains(w.Body.String(), "Revenus à la valeur des fichiers .env (absents de la sauvegarde) : Dossiers : règles,") {
		t.Fatalf("%s", w.Body.String())
	}
	v, _ := settings.Load(ctx, st)
	if v["alerts.min"] != "haute" || v["scan.interval"] != "" || v["fleet.folders"] != "" || v["connectors.github_token"] != "ghp_TOP-SECRET" {
		t.Errorf("%v", v)
	}
	if w := uploadBackup(t, h, `{"bonjour":1}`, true); !strings.Contains(w.Body.String(), "n&#39;est pas une sauvegarde") {
		t.Errorf("autre fichier : %s", w.Body.String())
	}

	// Une règle de dossier modifiée à la main dans le fichier : refusée comme au dashboard.
	bad := strings.Replace(file, `"alerts.min": "haute"`, `"alerts.min": "haute", "fleet.folders": "sans-egal"`, 1)
	if w := uploadBackup(t, h, bad, true); !strings.Contains(w.Body.String(), "sauvegarde refusée, rien n&#39;a été changé. Dossiers : règles") {
		t.Errorf("règle illisible : %s", w.Body.String())
	}
	if v, _ := settings.Load(ctx, st); v["fleet.folders"] != "" {
		t.Errorf("rien ne doit changer : %v", v)
	}

	// Des réglages illisibles ne sont ni exportés comme vides ni écrasés : repair d'abord.
	if err := st.SetMeta(ctx, settings.MetaKey, "{illisible"); err != nil {
		t.Fatal(err)
	}
	if code, body, _ := get(t, h, "GET", "/parametres/sauvegarde", nil); code != http.StatusConflict || !strings.Contains(body, "argonis settings repair") {
		t.Errorf("export de réglages illisibles : %d %s", code, body)
	}
	if w := uploadBackup(t, h, file, true); !strings.Contains(w.Body.String(), "argonis settings repair") {
		t.Errorf("import sur des réglages illisibles : %s", w.Body.String())
	}
	if raw, _ := st.Meta(ctx, settings.MetaKey); raw != "{illisible" {
		t.Errorf("réglages illisibles écrasés : %q", raw)
	}
}
