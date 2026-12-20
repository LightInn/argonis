package web

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/export"
)

// exportFindings : la liste de la page Failles à télécharger, en CSV ou en JSON. Les filtres
// de la page s'appliquent (q, severity, kev, priority, relevance, dismissed…) ; all=1 prend
// tout, bruit et constats écartés compris. Mêmes colonnes que `argonis export`.
func (s *Server) exportFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = export.FormatCSV
	}
	if format != export.FormatCSV && format != export.FormatJSON {
		http.Error(w, "format : csv ou json", http.StatusBadRequest)
		return
	}
	f := filterFrom(q)
	f.Offset, f.Limit = 0, export.NoLimit
	if q.Get("all") == "1" {
		f.All, f.Dismissed, f.Relevance = true, false, ""
	}
	found, err := s.Store.FindingRefs(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	name := "argonis-failles-" + time.Now().Format("2006-01-02") + "." + format
	h := w.Header()
	h.Set("Content-Type", export.ContentType(format))
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	if err := export.Findings(w, format, found); err != nil {
		slog.Warn("export des failles", "erreur", err)
	}
}
