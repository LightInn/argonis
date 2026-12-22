package remote

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// TriageRequest change le suivi d'un constat (cible, faille), comme la colonne « Suivi » du
// dashboard : à traiter, en cours, reportée (jusqu'à until), risque accepté ou faux positif
// (ces deux derniers avec une justification).
type TriageRequest struct {
	TargetID string `json:"target_id"`
	VulnID   string `json:"vuln_id"`
	Status   string `json:"status"`
	Note     string `json:"note"`
	// Until : RFC3339 ou AAAA-MM-JJ, requis pour « postponed »
	Until string `json:"until"`
	// Group (v0.20) : la même décision pour tous les constats de cette faille sur ce paquet
	// (toutes versions) dans le projet de la cible (voir store.TriageGroupOf).
	Group bool `json:"group,omitempty"`
	// Everywhere (v0.22) : comme group, tous projets confondus (toutes les cibles visibles).
	Everywhere bool `json:"everywhere,omitempty"`
}

// TriageResponse est le suivi enregistré.
type TriageResponse struct {
	TargetID    string `json:"target_id"`
	VulnID      string `json:"vuln_id"`
	Status      string `json:"status"`
	StatusLabel string `json:"status_label"`
	Note        string `json:"note"`
	Until       string `json:"until,omitempty"`
	// Count et Targets (v0.20, décision groupée seulement) : les constats décidés et leurs cibles ;
	// Replaced : ceux d'autres cibles qui portaient déjà une décision, remplacée.
	Count    int      `json:"count,omitempty"`
	Targets  []string `json:"targets,omitempty"`
	Replaced int      `json:"replaced,omitempty"`
}

func parseUntil(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Parse("2006-01-02", s)
}

// triage enregistre un suivi décidé depuis l'appareil. Mêmes règles que le dashboard, même
// historique (triage_log).
func (s *Server) triage(ctx context.Context, w http.ResponseWriter, r *http.Request, device string) {
	ctx = store.WithActor(ctx, store.ActorDevice, device)
	var req TriageRequest
	if !decode(w, r, &req) {
		return
	}
	req.TargetID, req.VulnID, req.Status = strings.TrimSpace(req.TargetID), strings.TrimSpace(req.VulnID), strings.TrimSpace(req.Status)
	if req.TargetID == "" || req.VulnID == "" {
		fail(w, http.StatusBadRequest, CodeInvalid, "target_id et vuln_id sont requis")
		return
	}
	until, err := parseUntil(req.Until)
	if err != nil {
		fail(w, http.StatusBadRequest, CodeInvalid, "date until illisible (RFC3339 ou AAAA-MM-JJ)")
		return
	}
	var g store.TriageGroup
	switch {
	case req.Everywhere:
		g, err = s.Store.SetTriageEverywhere(ctx, req.TargetID, req.VulnID, req.Status, req.Note, until)
	case req.Group:
		g, err = s.Store.SetTriageGroup(ctx, req.TargetID, req.VulnID, req.Status, req.Note, until)
	default:
		err = s.Store.SetTriage(ctx, req.TargetID, req.VulnID, req.Status, req.Note, until)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		fail(w, http.StatusNotFound, CodeNotFound, "cible ou constat inconnu")
		return
	case errors.Is(err, store.ErrNote), errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeInvalid, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	out := TriageResponse{TargetID: req.TargetID, VulnID: req.VulnID, Status: req.Status, StatusLabel: store.StatusLabel(req.Status)}
	if req.Group || req.Everywhere {
		out.Count, out.Targets, out.Replaced = g.Findings, g.Targets, g.Replaced
	}
	if req.Status != store.StatusOpen {
		out.Note = strings.TrimSpace(req.Note)
	}
	if req.Status == store.StatusPostponed {
		out.Until = until.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}
