package remote

import (
	"context"
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// UpdateInfo est l'état des mises à jour d'Argonis.
type UpdateInfo struct {
	Version   string        `json:"version"`
	Latest    string        `json:"latest,omitempty"`
	Available bool          `json:"available"`
	Running   bool          `json:"running"`
	Error     string        `json:"error,omitempty"`
	CheckedAt *time.Time    `json:"checked_at,omitempty"`
	Changelog []update.Note `json:"changelog"`
}

// SettingsView est la réponse de GET et PATCH /api/v1/settings.
type SettingsView struct {
	Groups    []settings.Group    `json:"groups"`
	Fields    []settings.Current  `json:"fields"`
	TestAlert settings.TestResult `json:"test_alert"`
	Report    settings.TestResult `json:"report"` // rapport de la semaine demandé : en attente, ou dernier envoi
	// ConnectorTest : le dernier test du connecteur de dépôts (ajouté en v0.7).
	ConnectorTest store.ConnectorTest `json:"connector_test"`
	// PRSync : date et erreur éventuelle de la dernière lecture des PR de Renovate (ajouté en v0.7).
	PRSync settings.PRSync `json:"pr_sync"`
	// RepoCatalog : les dépôts lisibles avec le jeton GitHub en lecture, à proposer à cocher (ajouté en v0.12).
	RepoCatalog store.RepoCatalog `json:"repo_catalog"`
	Update      UpdateInfo        `json:"update"`
}

func (s *Server) settingsView(ctx context.Context) (SettingsView, error) {
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return SettingsView{}, err
	}
	v := SettingsView{Groups: settings.Groups, Fields: cur, TestAlert: settings.LastTest(ctx, s.Store), Report: settings.LastReport(ctx, s.Store), ConnectorTest: settings.LastConnectorTest(ctx, s.Store), PRSync: settings.LastPRSync(ctx, s.Store)}
	v.RepoCatalog = s.Store.RepoCatalog(ctx)
	v.Update = s.updateInfo(ctx)
	return v, nil
}

func (s *Server) updateInfo(ctx context.Context) UpdateInfo {
	u := UpdateInfo{Version: s.Version, Changelog: settings.Changelog(ctx, s.Store)}
	if u.Changelog == nil {
		u.Changelog = []update.Note{}
	}
	u.Latest, _ = s.Store.Meta(ctx, store.MetaUpdateLatest)
	state, msg := s.Store.UpdateState(ctx)
	at, _ := s.Store.Meta(ctx, store.MetaUpdateCheckedAt)
	if t, err := time.Parse(time.RFC3339, at); err == nil {
		u.CheckedAt = &t
	}
	u.Running = state == "running"
	if state == "error" {
		u.Error = msg
	}
	u.Available = u.Latest != "" && update.Newer(s.Version, u.Latest)
	return u
}

func (s *Server) getSettings(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	v, err := s.settingsView(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// patchSettings modifie les réglages : {"set":{clé:valeur}, "clear":[clé], "append":{clé:valeur}, "drop":{clé:[position]}}.
// Tout est validé avant d'enregistrer quoi que ce soit.
func (s *Server) patchSettings(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	var ch settings.Change
	if !decode(w, r, &ch) {
		return
	}
	if _, err := settings.Save(ctx, s.Store, s.Fallback, ch); err != nil {
		// Les erreurs de validation sont lisibles et ne contiennent jamais de secret.
		if _, _, lerr := settings.Snapshot(ctx, s.Store, s.Fallback); lerr != nil {
			s.internal(w, lerr)
			return
		}
		fail(w, http.StatusBadRequest, CodeInvalid, err.Error())
		return
	}
	s.getSettings(ctx, w, r, "")
}

func (s *Server) testAlert(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	if err := settings.RequestTest(ctx, s.Store); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"requested": true})
}

func (s *Server) sendReport(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !settings.HasReportHook(cur) {
		fail(w, http.StatusConflict, CodeNoHook, settings.ErrNoDestination.Error())
		return
	}
	if err := settings.RequestReport(ctx, s.Store); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"requested": true})
}

func (s *Server) testConnector(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	if err := settings.RequestConnectorTest(ctx, s.Store); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"requested": true})
}

// requestRepoCatalog demande au collecteur la liste des dépôts lisibles avec le jeton.
func (s *Server) requestRepoCatalog(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	if err := s.Store.RequestRepoCatalog(ctx); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"requested": true})
}

// requestUpdate demande l'installation de la dernière version ; le collecteur (root) s'en charge.
func (s *Server) requestUpdate(ctx context.Context, w http.ResponseWriter, _ *http.Request, _ string) {
	u := s.updateInfo(ctx)
	if u.Running {
		fail(w, http.StatusConflict, "update_running", "une mise à jour est déjà en cours")
		return
	}
	if !u.Available {
		fail(w, http.StatusConflict, "up_to_date", "Argonis est déjà à jour")
		return
	}
	_ = s.Store.StartUpdate(ctx, "")
	if err := s.Store.SetMeta(ctx, store.MetaUpdateRequest, time.Now().UTC().Format(time.RFC3339)); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"requested": true})
}

var _ = config.Config{}
