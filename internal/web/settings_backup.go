package web

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/settings"
)

// maxBackup : la taille d'une sauvegarde des réglages acceptée à l'import.
const maxBackup = 1 << 20

// exportSettings télécharge les réglages enregistrés, sans les secrets (seulement nommés) :
// le dashboard ne les rend jamais. Avec les secrets chiffrés : sudo argonis settings export --secrets.
func (s *Server) exportSettings(w http.ResponseWriter, r *http.Request) {
	v, err := settings.LoadReadable(r.Context(), s.Store)
	if errors.Is(err, settings.ErrUnreadable) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	out, err := settings.Export(v, s.Version, time.Now())
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="argonis-reglages-%s.json"`, time.Now().Format("2006-01-02")))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}

// importSettings restaure une sauvegarde envoyée depuis le panneau. Ses secrets chiffrés ne
// sont pas lus ici (la clé ne passe pas par le navigateur) : ceux de ce serveur sont gardés.
func (s *Server) importSettings(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBackup+64<<10)
	const tab = settings.GroupUpdates
	f, _, err := r.FormFile("backup")
	if err != nil {
		s.settingsPanel(w, r, tab, "", inputError("Choisissez le fichier de sauvegarde (argonis-reglages-….json)."))
		return
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBackup))
	if err != nil {
		s.settingsPanel(w, r, tab, "", err)
		return
	}
	cur, err := settings.LoadReadable(r.Context(), s.Store)
	if errors.Is(err, settings.ErrUnreadable) {
		s.settingsPanel(w, r, tab, "", inputError(err.Error()))
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	res, err := settings.ReadBackup(data, cur)
	if err != nil {
		s.settingsPanel(w, r, tab, "", inputError(err.Error()))
		return
	}
	if _, err := settings.Save(r.Context(), s.Store, s.Fallback, res.Change); err != nil {
		s.settingsPanel(w, r, tab, "", err)
		return
	}
	s.forgetSober()
	s.settingsPanel(w, r, tab, s.Place.Say(restoreMessage(res)), nil)
}

func restoreMessage(r settings.Restore) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Sauvegarde restaurée : %d %s. Le collecteur les applique dans les 10 secondes.", len(r.Change.Set), map[bool]string{true: "réglage", false: "réglages"}[len(r.Change.Set) < 2])
	if len(r.Change.Clear) > 0 {
		fmt.Fprintf(&b, " Revenus à la valeur des fichiers .env (absents de la sauvegarde) : %s.", strings.Join(labels(r.Change.Clear), ", "))
	}
	if r.Sealed {
		b.WriteString(" Ses secrets chiffrés n'ont pas été lus ici : sudo argonis settings import sur ce serveur, avec leur clé.")
	}
	if len(r.Missing) > 0 {
		fmt.Fprintf(&b, " Secrets à saisir : %s.", strings.Join(labels(r.Missing), ", "))
	}
	if len(r.Unknown) > 0 {
		fmt.Fprintf(&b, " Laissés de côté (inconnus de cette version) : %s.", strings.Join(r.Unknown, ", "))
	}
	return b.String()
}

// labels : le libellé de chaque réglage, tel que le panneau l'affiche.
func labels(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if f, ok := settings.Lookup(k); ok {
			out = append(out, f.Label)
			continue
		}
		out = append(out, k)
	}
	return out
}
