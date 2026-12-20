package web

import (
	"context"
	"net/http"
	"strings"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Rangements proposés (store.RuleSuggestions) : acceptés d'un clic depuis Projets. Les règles
// s'ajoutent à celles en vigueur et s'enregistrent comme un réglage (Réglages, Interface), où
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
	return s.Store.SetFleetRules(ctx, folders, labels)
}

// suggestions : les rangements proposés sur Projets, hors d'un dossier.
func (d *projetsData) suggestions(ctx context.Context, st *store.Store) error {
	if d.Folder != "" || d.Label != "" {
		return nil
	}
	var err error
	d.Suggested, err = st.RuleSuggestions(ctx)
	return err
}
