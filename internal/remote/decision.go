package remote

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// ActionDecision : la décision prise sur un geste entier (ajoutée en v0.14). status :
// in_progress, postponed (jusqu'à until) ou accepted (avec note) ; false_positive (avec note) sur
// un geste expose : la décision « pas exposée » de sa cible (voir NotExposed), qui tombe quand
// l'exposition change. changed : des failles en sont
// sorties depuis la décision (elle tient). lapsed : la décision ne tient plus (une faille entrée,
// exploitée ou devenue urgente, une cible exposée, geste devenu urgent ou plus prioritaire, report échu ; why dit
// pourquoi), le geste compte de nouveau.
type ActionDecision struct {
	Status      string `json:"status"`
	StatusLabel string `json:"status_label"`
	Note        string `json:"note"`
	Until       string `json:"until,omitempty"`
	DecidedAt   string `json:"decided_at"`
	Changed     bool   `json:"changed"`
	Lapsed      bool   `json:"lapsed"`
	Why         string `json:"why,omitempty"`
}

func decisionOf(d *store.ActionDecision) *ActionDecision {
	if d == nil {
		return nil
	}
	return &ActionDecision{
		Status: d.Status, StatusLabel: store.StatusLabel(d.Status), Note: d.Note, Until: rfc(d.Until),
		DecidedAt: rfc(d.DecidedAt), Changed: d.Changed, Lapsed: d.Lapsed, Why: d.Why,
	}
}

// ActionDecisionRequest décide d'un geste du plan : open (retirer la décision), in_progress,
// postponed (until requis), accepted (note requise) ou, pour un geste expose seulement,
// false_positive (note requise).
type ActionDecisionRequest struct {
	ActionID string `json:"action_id"`
	Status   string `json:"status"`
	Note     string `json:"note"`
	Until    string `json:"until"` // RFC3339 ou AAAA-MM-JJ
}

// ActionDecisionResponse : le geste décidé, et la décision enregistrée.
type ActionDecisionResponse struct {
	ActionID string          `json:"action_id"`
	Title    string          `json:"title"`
	Status   string          `json:"status"`
	Decision *ActionDecision `json:"decision"` // null quand la décision est retirée
}

// actionDecision enregistre une décision sur un geste, prise depuis l'appareil. Mêmes règles que
// le dashboard, même historique.
func (s *Server) actionDecision(ctx context.Context, w http.ResponseWriter, r *http.Request, device string) {
	ctx = store.WithActor(ctx, store.ActorDevice, device)
	var req ActionDecisionRequest
	if !decode(w, r, &req) {
		return
	}
	req.ActionID, req.Status = strings.TrimSpace(req.ActionID), strings.TrimSpace(req.Status)
	if req.ActionID == "" || req.Status == "" {
		fail(w, http.StatusBadRequest, CodeInvalid, "action_id et status sont requis")
		return
	}
	until, err := parseUntil(req.Until)
	if err != nil {
		fail(w, http.StatusBadRequest, CodeInvalid, "date until illisible (RFC3339 ou AAAA-MM-JJ)")
		return
	}
	a, err := s.Store.SetActionDecision(ctx, req.ActionID, req.Status, req.Note, until)
	switch {
	case errors.Is(err, store.ErrNoAction):
		fail(w, http.StatusNotFound, CodeNotFound, "geste inconnu ou déjà fait (relire le plan d'action)")
		return
	case errors.Is(err, store.ErrNote), errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeInvalid, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	out := ActionDecisionResponse{ActionID: a.ID, Title: a.Title, Status: req.Status}
	if req.Status != store.StatusOpen {
		d := &ActionDecision{Status: req.Status, StatusLabel: store.StatusLabel(req.Status), Note: strings.TrimSpace(req.Note), DecidedAt: rfc(time.Now())}
		if req.Status == store.StatusPostponed {
			d.Until = rfc(until)
		}
		out.Decision = d
	}
	writeJSON(w, http.StatusOK, out)
}
