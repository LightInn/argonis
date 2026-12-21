package web

import (
	"net/http"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Dashboard servi en clair depuis Internet. Avec un mot de passe, le navigateur reçoit le défi
// HTTP Basic et ne voit jamais /connexion, où l'avertissement était dit : l'aperçu le dit
// donc en tête, comme une machine muette, jusqu'à ce qu'un administrateur accepte ce risque.
// La décision est gardée en base (meta) et rappelée dans Réglages › Accès, qui peut la retirer.

const pathClearAccept = "/acces/en-clair" // repris tel quel par index.html et partials.html

// clearWarning : la requête arrive en HTTP simple depuis une adresse publique, et personne
// n'a accepté ce risque. Jamais en HTTPS (direct, ou derrière un proxy de confiance qui le
// dit), ni en boucle locale (donc ni par tunnel SSH), ni depuis un réseau privé ou un VPN :
// Réglages › Accès en parle, l'aperçu non.
func (s *Server) clearWarning(r *http.Request) (bool, error) {
	if s.exposureOf(r).Level != exposedBad {
		return false, nil
	}
	v, err := s.Store.Meta(r.Context(), store.MetaClearAccepted)
	return v == "", err
}

// clearAccepted : quand un administrateur a accepté le dashboard en clair (zéro : jamais).
func (s *Server) clearAccepted(r *http.Request) time.Time {
	v, err := s.Store.Meta(r.Context(), store.MetaClearAccepted)
	if err != nil {
		return time.Time{}
	}
	return store.ParseTime(v)
}

// acceptClear enregistre (accept=1) ou retire la décision. Fermée aux sessions de lecture
// (absente de readerRoutes) ; l'aperçu retire sa ligne, Réglages › Accès se recharge.
func (s *Server) acceptClear(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	v := ""
	if r.PostForm.Get("accept") == "1" {
		v = time.Now().UTC().Format(time.RFC3339)
	}
	if err := s.Store.SetMeta(r.Context(), store.MetaClearAccepted, v); err != nil {
		s.fail(w, err)
		return
	}
	if v == "" {
		w.Header().Set("HX-Refresh", "true")
	}
	w.WriteHeader(http.StatusOK) // la ligne de l'aperçu est remplacée par rien
}
