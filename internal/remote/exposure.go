package remote

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/LightInn/argonis/internal/store"
)

// NotExposed : la décision « cette cible n'est pas exposée » (ajoutée pour l'issue 36). Tant
// qu'elle tient, les constats de la cible n'ont ni le bonus d'exposition ni la raison exposed, et
// ses gestes expose sortent des urgents (decision.status false_positive). lapsed : l'exposition a
// changé depuis (nouveau port, adresse publique), why dit quoi ; la cible compte de nouveau comme
// exposée.
type NotExposed struct {
	Note      string `json:"note"`
	DecidedAt string `json:"decided_at"`
	Lapsed    bool   `json:"lapsed"`
	Why       string `json:"why,omitempty"`
}

func notExposedOf(d *store.ExposureDecision) *NotExposed {
	if d == nil {
		return nil
	}
	return &NotExposed{Note: d.Note, DecidedAt: rfc(d.DecidedAt), Lapsed: d.Lapsed, Why: d.Why}
}

// ExposureRequest : exposed false pose la décision « pas exposée » (note requise), true la retire.
type ExposureRequest struct {
	TargetID string `json:"target_id"`
	Exposed  bool   `json:"exposed"`
	Note     string `json:"note"`
}

// ExposureResponse : la cible et la décision qui la porte désormais (null : retirée).
type ExposureResponse struct {
	TargetID   string      `json:"target_id"`
	NotExposed *NotExposed `json:"not_exposed"`
}

// targetExposure pose ou retire la décision « pas exposée » sur une cible. Mêmes règles que le
// dashboard, même historique.
func (s *Server) targetExposure(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	var req ExposureRequest
	if !decode(w, r, &req) {
		return
	}
	if req.TargetID = strings.TrimSpace(req.TargetID); req.TargetID == "" {
		fail(w, http.StatusBadRequest, CodeInvalid, "target_id est requis")
		return
	}
	err := s.Store.SetExposureDecision(ctx, req.TargetID, req.Exposed, req.Note)
	switch {
	case errors.Is(err, store.ErrNoTarget):
		fail(w, http.StatusNotFound, CodeNotFound, "cible inconnue ou absente (identifiants dans la vue d'ensemble)")
		return
	case errors.Is(err, store.ErrNote):
		fail(w, http.StatusBadRequest, CodeInvalid, "note requise : pourquoi la cible n'est pas exposée (gardé dans l'historique)")
		return
	case errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeInvalid, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	out := ExposureResponse{TargetID: req.TargetID}
	if !req.Exposed {
		t, err := s.Store.TargetSummary(ctx, req.TargetID)
		if err != nil {
			s.internal(w, err)
			return
		}
		out.NotExposed = notExposedOf(t.NotExposed)
	}
	writeJSON(w, http.StatusOK, out)
}
