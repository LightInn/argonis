package remote

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// OpenPRInfo dit si l'ouverture de PR est possible (réglage activé, jeton d'écriture renseigné),
// et sinon pourquoi (ajouté en v0.7).
type OpenPRInfo struct {
	Enabled bool   `json:"enabled"`
	Reason  string `json:"reason,omitempty"`
}

// OpenPRRequest désigne la ligne à monter : l'action du plan, et la déclaration (dépôt, fichier).
type OpenPRRequest struct {
	Action string `json:"action"`
	Repo   string `json:"repo"`
	File   string `json:"file"`
}

// OpenPRAccepted : la demande est déposée, le collecteur l'exécute. Name sert à suivre le résultat.
type OpenPRAccepted struct {
	Requested bool   `json:"requested"`
	Status    string `json:"status"`
	Repo      string `json:"repo"`
	File      string `json:"file"`
	Name      string `json:"name"`
}

// OpenPRStatus : l'issue de la dernière demande pour une ligne. state : pending, ok ou error.
type OpenPRStatus struct {
	State    string `json:"state"`
	URL      string `json:"url,omitempty"`
	Number   int    `json:"number,omitempty"`
	Existing bool   `json:"existing,omitempty"`
	Message  string `json:"message,omitempty"`
	At       string `json:"at,omitempty"`
}

func (s *Server) openPRInfo(ctx context.Context) (OpenPRInfo, error) {
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return OpenPRInfo{}, err
	}
	ok, why := settings.OpenPRStatus(cur)
	return OpenPRInfo{Enabled: ok, Reason: why}, nil
}

// openPR dépose une demande d'ouverture de PR. Écriture sur GitHub : le collecteur la mène, avec son
// jeton d'écriture, et ne fusionne jamais. Un client ne l'appelle qu'avec l'accord de l'utilisateur.
func (s *Server) openPR(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	var req OpenPRRequest
	if !decode(w, r, &req) {
		return
	}
	req.Action, req.Repo, req.File = strings.TrimSpace(req.Action), strings.TrimSpace(req.Repo), strings.TrimSpace(req.File)
	if req.Action == "" || req.Repo == "" || req.File == "" {
		fail(w, http.StatusBadRequest, CodeInvalid, "action, repo et file sont requis")
		return
	}
	info, err := s.openPRInfo(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	if !info.Enabled {
		fail(w, http.StatusConflict, "open_pr_disabled", info.Reason)
		return
	}
	got, err := s.Store.RequestOpenPR(ctx, req.Action, req.Repo, req.File)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, OpenPRAccepted{Requested: true, Status: "pending", Repo: got.Repo, File: got.File, Name: got.Name})
	case errors.Is(err, store.ErrOpenPRNotFound):
		fail(w, http.StatusNotFound, CodeNotFound, err.Error())
	case errors.Is(err, store.ErrOpenPRBusy):
		fail(w, http.StatusConflict, "open_pr_busy", err.Error())
	case errors.Is(err, store.ErrOpenPRNotOpenable):
		fail(w, http.StatusConflict, "open_pr_not_openable", err.Error())
	default:
		s.internal(w, err)
	}
}

// openPRStatus rend l'issue de la dernière demande pour une ligne (repo, file, name du POST).
func (s *Server) openPRStatus(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	res, ok := s.Store.OpenPRResultFor(ctx, q.Get("repo"), q.Get("file"), q.Get("name"))
	if !ok {
		fail(w, http.StatusNotFound, CodeNotFound, "aucune demande pour cette ligne")
		return
	}
	out := OpenPRStatus{State: res.State, URL: res.URL, Number: res.Number, Existing: res.Existing, Message: res.Message}
	if !res.At.IsZero() {
		out.At = res.At.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}
