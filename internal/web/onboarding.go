package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

// Première installation : la vue d'ensemble propose, dans l'ordre et une chose à la fois, ce
// qui manque vraiment. Chaque étape se fait sur la carte même ou sur un seul onglet, se passe
// d'un clic et disparaît une fois faite. Rien ne bloque : c'est une carte, pas un assistant.

// Étapes, dans l'ordre.
const (
	stepAlerts    = "alerts"    // une destination d'alerte
	stepAddress   = "address"   // l'adresse du dashboard (liens des alertes, passkeys)
	stepRepos     = "repos"     // les dépôts d'infrastructure
	stepIntrusion = "intrusion" // le contrôle d'intrusion, et sa référence validée
)

var onboardingSteps = []string{stepAlerts, stepAddress, stepRepos, stepIntrusion}

var onboardingTitles = map[string]string{
	stepAlerts:    "une destination d'alerte",
	stepAddress:   "l'adresse du dashboard",
	stepRepos:     "vos dépôts",
	stepIntrusion: "le contrôle d'intrusion",
}

// metaOnboardingSkipped : les étapes passées, séparées par des virgules.
const metaOnboardingSkipped = "onboarding_skipped"

// onboardStep est la carte de l'étape à faire.
type onboardStep struct {
	ID      string
	N, Of   int
	Later   []string // les étapes suivantes, nommées
	Guess   string   // adresse du dashboard proposée : un domaine en HTTPS connu, sinon celle de la requête
	Clear   bool     // l'adresse proposée est en clair (http, hors localhost)
	Local   bool     // l'adresse proposée ne s'ouvre que sur ce poste (localhost, par tunnel SSH)
	Off     bool     // contrôle d'intrusion désactivé
	Message string   // ce que le dernier geste a fait
	Error   string
	Done    bool // tout est fait ou passé (après un geste : dire que c'est prêt)
}

// onboarding : l'étape à proposer (nil : rien à proposer).
//
// Rien pour une session de lecture (elle ne peut rien régler), rien non plus dans la vue d'un
// dossier (l'installation concerne toute la flotte), ni quand
// les réglages enregistrés sont illisibles : lus vides, ils feraient proposer ce qui est déjà
// réglé, et l'enregistrer les écraserait sans copie (argonis settings repair les met de côté).
func (s *Server) onboarding(r *http.Request) (*onboardStep, error) {
	ctx := r.Context()
	if reader(r) || store.FolderScope(ctx) != "" {
		return nil, nil //nolint:nilnil // rien à proposer : pas de carte
	}
	if _, err := settings.LoadReadable(ctx, s.Store); errors.Is(err, settings.ErrUnreadable) {
		return nil, nil //nolint:nilnil // rien à proposer : pas de carte
	}
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return nil, err
	}
	done, err := s.stepsDone(ctx, cur)
	if err != nil {
		return nil, err
	}
	skipped := s.skippedSteps(ctx)
	var todo []string
	for _, id := range onboardingSteps {
		if !done[id] && !skipped[id] {
			todo = append(todo, id)
		}
	}
	if len(todo) == 0 {
		return nil, nil //nolint:nilnil // rien à proposer : pas de carte
	}
	st := &onboardStep{ID: todo[0], N: slices.Index(onboardingSteps, todo[0]) + 1, Of: len(onboardingSteps)}
	if st.ID == stepAddress {
		st.Guess = s.dashboardGuess(r)
		st.Clear, st.Local = inClear(st.Guess), onThisHost(st.Guess)
	}
	for _, id := range todo[1:] {
		st.Later = append(st.Later, onboardingTitles[id])
	}
	st.Off = value(cur, "intrusion.interval") == "off" || value(cur, "intrusion.interval") == ""
	return st, nil
}

// stepsDone : les étapes faites, d'après les réglages effectifs et l'état du contrôle d'intrusion.
func (s *Server) stepsDone(ctx context.Context, cur []settings.Current) (map[string]bool, error) {
	nodes, err := s.Store.IntrusionNodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		return nil, err
	}
	validated := slices.ContainsFunc(nodes, func(n store.IntrusionNode) bool { return n.Validated })
	off := value(cur, "intrusion.interval") == "off"
	return map[string]bool{
		stepAlerts:    settings.HasHooks(cur),
		stepAddress:   value(cur, keyDashboardURL) != "",
		stepRepos:     value(cur, keyRepos) != "",
		stepIntrusion: !off && validated,
	}, nil
}

func (s *Server) skippedSteps(ctx context.Context) map[string]bool {
	raw, _ := s.Store.Meta(ctx, metaOnboardingSkipped)
	out := map[string]bool{}
	for _, id := range strings.Split(raw, ",") {
		out[id] = id != ""
	}
	return out
}

func value(cur []settings.Current, key string) string {
	for _, c := range cur {
		if c.Key == key {
			return c.Value
		}
	}
	return ""
}

// dashboardGuess : l'adresse à proposer pour le dashboard. Celle par laquelle ce navigateur le
// voit quand elle est en HTTPS sur un nom de domaine ; sinon un domaine en HTTPS déjà connu
// (celui d'une passkey enregistrée : le dashboard y a été servi), plutôt qu'une adresse en
// clair ou une adresse IP ; à défaut, celle de la requête, que la carte dit en clair.
func (s *Server) dashboardGuess(r *http.Request) string {
	scheme := schemeHTTP
	if isHTTPS(r) {
		scheme = schemeHTTPS
	}
	seen := scheme + "://" + r.Host
	if scheme == schemeHTTPS && net.ParseIP(hostOnly(r.Host)) == nil {
		return seen
	}
	ps, err := s.Store.Passkeys(r.Context())
	if err != nil {
		return seen
	}
	for _, p := range slices.Backward(ps) { // la plus récente d'abord
		if p.RPID != "" && p.RPID != hostLocal && net.ParseIP(p.RPID) == nil {
			return schemeHTTPS + "://" + p.RPID
		}
	}
	return asLocalhost(seen)
}

// asLocalhost : une adresse de boucle locale (127.0.0.1, ::1, celle d'un tunnel SSH) se dit
// localhost, au même port : une passkey s'y enregistre, pas sur une adresse IP.
func asLocalhost(addr string) string {
	u, err := url.Parse(addr)
	if err != nil {
		return addr
	}
	if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
		return addr
	}
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(hostLocal, p)
	} else {
		u.Host = hostLocal
	}
	return u.String()
}

// onThisHost : une adresse qui ne s'ouvre que sur le poste qui la sert (localhost, boucle
// locale) ; les liens des alertes reçues ailleurs, au téléphone, n'y mènent pas.
func onThisHost(addr string) bool {
	u, err := url.Parse(addr)
	if err != nil {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return strings.EqualFold(h, hostLocal) || strings.HasSuffix(strings.ToLower(h), ".localhost") || (ip != nil && ip.IsLoopback())
}

// inClear : une adresse de dashboard en clair (http) ailleurs que sur la machine même. Les
// liens des alertes y mènent en clair, et une passkey ne s'y enregistre pas.
func inClear(addr string) bool {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != schemeHTTP {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return host != hostLocal && (ip == nil || !ip.IsLoopback())
}

// onboardingAction fait le geste d'une étape depuis sa carte, puis montre la suivante.
func (s *Server) onboardingAction(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	ctx := r.Context()
	msg, err := s.onboardingDo(ctx, r)
	st, oerr := s.onboarding(r)
	if oerr != nil {
		s.fail(w, oerr)
		return
	}
	if st == nil {
		st = &onboardStep{Done: true}
	}
	st.Message = msg
	if err != nil {
		st.Message, st.Error = "", err.Error()
	}
	s.render(w, "index", "onboarding", st)
}

func (s *Server) onboardingDo(ctx context.Context, r *http.Request) (string, error) {
	val := strings.TrimSpace(r.PostForm.Get("value"))
	save := func(ch settings.Change) error {
		_, err := settings.Save(ctx, s.Store, s.Fallback, ch)
		return err
	}
	switch r.PathValue("action") {
	case "skip":
		return s.skipStep(ctx, r.PostForm.Get("step"))
	case stepAlerts:
		if val == "" {
			return "", inputError("Collez l'adresse de la destination.")
		}
		// Save valide l'adresse (et la refuse avec la raison)
		if err := save(settings.Change{Append: map[string]string{"alerts.webhooks": val}}); err != nil {
			return "", err
		}
		return "Destination ajoutée : un message d'essai y part dans les 10 secondes.", settings.RequestTest(ctx, s.Store)
	case stepAddress:
		if val == "" {
			return "", inputError("Indiquez l'adresse du dashboard.")
		}
		ch := settings.Change{Set: map[string]string{keyDashboardURL: val}}
		if errs := settings.FieldErrors(ch); len(errs) > 0 {
			return "", inputError(errs[keyDashboardURL])
		}
		msg := "Adresse enregistrée : les alertes y mènent."
		switch {
		case onThisHost(val):
			msg = "Adresse enregistrée : les liens des alertes ne s'ouvriront que sur ce poste."
		case inClear(val):
			msg = "Adresse enregistrée, en clair : les liens des alertes le seront aussi."
		}
		return msg, save(ch)
	case stepIntrusion:
		return "Contrôle d'intrusion activé : premier passage cette nuit, à l'heure creuse.", save(settings.Change{Set: map[string]string{"intrusion.interval": "24h"}})
	}
	return "", inputError("geste inconnu")
}

// skipStep passe une étape : elle ne sera plus proposée, et reste possible dans les Réglages.
func (s *Server) skipStep(ctx context.Context, step string) (string, error) {
	if !slices.Contains(onboardingSteps, step) {
		return "", inputError("étape inconnue")
	}
	skipped := s.skippedSteps(ctx)
	skipped[step] = true
	var ids []string
	for _, id := range onboardingSteps {
		if skipped[id] {
			ids = append(ids, id)
		}
	}
	return "Étape passée : elle reste possible dans les Réglages.", s.Store.SetMeta(ctx, metaOnboardingSkipped, strings.Join(ids, ","))
}

// Chaînes partagées par l'accès, la première installation et les propositions de réglages.
const (
	keyDashboardURL = "alerts.dashboard_url" // réglage : adresse publique du dashboard
	schemeHTTPS     = "https"
	schemeHTTP      = "http"
)
