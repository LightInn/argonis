package web

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/export"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Rangements proposés (store.RuleSuggestions) : acceptés d'un clic depuis Projets. Les règles
// s'ajoutent à celles en vigueur et s'enregistrent comme un réglage (Réglages, Dossiers), où
// elles se relisent et se retirent ; elles valent tout de suite, sans attendre le collecteur.

// adopt ajoute les règles d'un rangement proposé, recalculé ici (le formulaire n'en donne
// que la clé : aucune règle ne vient du navigateur).
func (s *Server) adopt(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	ctx := r.Context()
	sg, ok, err := s.Store.Suggestion(ctx, r.PostForm.Get("key"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if !ok {
		http.Error(w, "rien à ranger : la flotte a changé, rechargez la page", http.StatusConflict)
		return
	}
	key := settings.KeyFolders
	if sg.Labels {
		key = settings.KeyLabels
	}
	if err := s.addRules(ctx, key, sg.Rules); err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}

// addRules ajoute des lignes aux règles en vigueur de key (dossiers ou étiquettes), les
// enregistre comme réglage et les applique. Les règles en vigueur sont celles que le collecteur
// a publiées : elles peuvent venir de l'environnement, qu'un réglage enregistré remplace.
func (s *Server) addRules(ctx context.Context, key string, lines []string) error {
	folders, labels, err := s.Store.FleetRules(ctx)
	if err != nil {
		return err
	}
	join := func(cur string) string { return strings.TrimSpace(cur + "\n" + strings.Join(lines, "\n")) }
	if key == settings.KeyFolders {
		folders = join(folders)
	} else {
		labels = join(labels)
	}
	value := map[string]string{settings.KeyFolders: folders, settings.KeyLabels: labels}[key]
	if _, err := settings.Save(ctx, s.Store, s.Fallback, settings.Change{Set: map[string]string{key: value}}); err != nil {
		return err
	}
	s.forgetSober()
	return s.publishFleetRules(ctx, key)
}

// publishFleetRules publie tout de suite les règles enregistrées, sans attendre que le
// collecteur relise les réglages (jusqu'à 10 s) : une règle ajoutée range les cibles dès la
// page suivante, et ?dossier=nouveau ne passe pas pour un dossier disparu. Une liste revenue à
// l'environnement (key n'est plus un réglage) attend le collecteur, seul à le connaître.
func (s *Server) publishFleetRules(ctx context.Context, key string) error {
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return err
	}
	rules := map[string]string{}
	for _, c := range cur {
		if c.Key != settings.KeyFolders && c.Key != settings.KeyLabels {
			continue
		}
		if c.Key == key && c.Source != sourceSetting {
			return nil
		}
		var lines []string
		for l := range strings.SplitSeq(c.Value, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
		rules[c.Key] = strings.Join(lines, "\n")
	}
	return s.Store.SetFleetRules(ctx, rules[settings.KeyFolders], rules[settings.KeyLabels])
}

// suggestions : les rangements proposés sur Projets, hors d'un dossier.
func (d *projetsData) suggestions(ctx context.Context, st *store.Store) error {
	if d.Folder != "" || d.Label != "" {
		return nil
	}
	var err error
	d.Suggested, err = st.RuleSuggestions(ctx, store.ScopeOf(ctx))
	return err
}

// fleetMarkdown : l'état de la flotte (ou du dossier, de l'étiquette) en Markdown, à coller
// dans un ticket. Servi en texte ; Projets le montre avec fleetMarkdownView.
func (s *Server) fleetMarkdown(w http.ResponseWriter, r *http.Request) {
	md, err := s.fleetMD(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="etat-flotte.md"`)
	_, _ = io.WriteString(w, md)
}

// fleetMarkdownView : le même état, déplié dans Projets avec « Copier » : un fichier texte brut
// s'afficherait à 980 px de large sur un téléphone, faute de viewport.
func (s *Server) fleetMarkdownView(w http.ResponseWriter, r *http.Request) {
	md, err := s.fleetMD(r)
	if err != nil {
		s.fail(w, err)
		return
	}
	ctx := r.Context()
	s.render(w, "partials", "fleetmd", fleetMDView{MD: md, Download: scopedURL("/projets/etat.md", store.FolderScope(ctx), store.LabelScope(ctx), "")})
}

// fleetMDView : l'état déplié, et le lien de son fichier, restreint comme lui.
type fleetMDView struct{ MD, Download string }

// paramSince : le début de « Corrigé » dans l'état en Markdown (AAAA-MM-JJ).
const paramSince = "depuis"

// fleetMD : l'état en Markdown.
func (s *Server) fleetMD(r *http.Request) (string, error) {
	now := time.Now()
	since := export.DefaultSince(now)
	if d, err := time.ParseInLocation(time.DateOnly, r.URL.Query().Get(paramSince), time.Local); err == nil && d.Before(now) {
		since = d
	}
	st, err := export.LoadFleet(r.Context(), s.Store, now, since)
	if err != nil {
		return "", err
	}
	st.Version = s.Version
	st.Link = s.dashboardLink(r)
	var b strings.Builder
	err = export.WriteMarkdown(&b, st)
	return b.String(), err
}

// dashboardLink : l'adresse du dashboard pour un lien qui sort du navigateur (ticket) : celle
// réglée (alerts.dashboard_url, ARGONIS_DASHBOARD_URL), à défaut celle de la requête.
func (s *Server) dashboardLink(r *http.Request) string {
	if cur, _, err := settings.Snapshot(r.Context(), s.Store, s.Fallback); err == nil {
		for _, c := range cur {
			if c.Key == keyDashboardURL && c.Value != "" {
				return strings.TrimRight(c.Value, "/")
			}
		}
	}
	if s.Fallback.DashboardURL != "" {
		return s.Fallback.DashboardURL
	}
	scheme := schemeHTTP
	if isHTTPS(r) {
		scheme = schemeHTTPS
	}
	return scheme + "://" + r.Host
}
