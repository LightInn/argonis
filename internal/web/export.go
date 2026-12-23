package web

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/export"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web/grid"
)

// exportFindings : la liste de la page Failles à télécharger, en CSV ou en JSON. Les filtres
// de la page s'appliquent (q, severity, kev, priority, relevance, dismissed…) ; all=1 prend
// tout, bruit et constats écartés compris ; sep=; sépare les colonnes du CSV par des
// points-virgules (Excel en français). Mêmes colonnes que `argonis export`.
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
	sep, err := export.ParseSep(q.Get("sep"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	translate(q, findingLegacy) // un lien d'export d'avant garde son sens
	f := filterFrom(q)
	f.Offset, f.Limit = 0, export.NoLimit
	everything := q.Get("all") == "1"
	if everything {
		f.Relevance = ""
	}
	found, err := s.Store.FindingRefs(r.Context(), f)
	if err != nil {
		s.fail(w, err)
		return
	}
	// Les règles de la liste : le fichier est ce qu'on voit.
	if !everything {
		match := findingMatch(findingSchema(nil, time.Now()), q)
		found = slices.DeleteFunc(found, func(x *store.Finding) bool { return !match(x) })
	}
	audit, err := export.LoadAudit(r.Context(), s.Store, found)
	if err != nil {
		s.fail(w, err)
		return
	}
	name := "argonis-failles-" + time.Now().Format("2006-01-02") + "." + format
	h := w.Header()
	h.Set("Content-Type", export.ContentType(format))
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	if err := export.Findings(w, format, sep, found, audit); err != nil {
		slog.Warn("export des failles", "erreur", err)
	}
}

// exportURL : l'adresse d'export de la liste affichée, avec ses filtres, dossier et étiquette
// compris : le fichier est la liste qu'on voit, même ouvert ailleurs que dans ce navigateur,
// sans le cookie du filtre. sep : séparateur du CSV ("" : virgule).
func exportURL(folder, label string, f store.FindingFilter, format, sep string, rules []string, everything bool) string {
	v := scopeValues(folder, label)
	for _, r := range rules {
		v.Add(grid.ParamFilter, r)
	}
	v.Set("format", format)
	for k, val := range map[string]string{"sep": sep, paramTarget: f.TargetID, "q": f.Query} {
		if val != "" {
			v.Set(k, val)
		}
	}
	if everything {
		v.Set(paramRelevance, periodAll)
	}
	return "/failles/export?" + v.Encode()
}

// scopeValues : le dossier et l'étiquette affichés, en paramètres d'adresse.
func scopeValues(folder, label string) url.Values {
	v := url.Values{}
	if folder != "" {
		v.Set(paramFolder, folder)
	}
	if label != "" {
		v.Set(paramLabel, label)
	}
	return v
}

// scopedURL : path restreint au dossier et à l'étiquette affichés (liens d'export, état en
// Markdown), avec ses propres paramètres (query, déjà encodés ; "" : aucun).
func scopedURL(path, folder, label, query string) string {
	v := scopeValues(folder, label)
	if extra, err := url.ParseQuery(query); err == nil {
		for k, vs := range extra {
			v[k] = vs
		}
	}
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}
