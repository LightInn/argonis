package web

import (
	"net"
	"net/http"
	"strings"

	"github.com/LightInn/argonis/internal/netlimit"
	"github.com/LightInn/argonis/internal/where"
)

// exposure : comment cette page est arrivée au navigateur, et ce que cela expose. Les passkeys
// n'existent qu'en HTTPS ou sur localhost ; en HTTP simple, le mot de passe et le cookie de
// session passent en clair.
type exposure struct {
	Level  string // exposedBad (en clair depuis Internet), "warn", "" (rien à dire)
	Text   string
	Listen string // ARGONIS_LISTEN, pour les marches à suivre
	Port   string // son port (8484 par défaut)
	Host   string // nom ou adresse de ce serveur, pour la commande ssh
	Domain string // domaine déclaré du dashboard, ou un exemple
	// Dans un pod : la release, et les commandes helm qui ouvrent l'Ingress en HTTPS.
	Release, Ingress, CertManager string
}

// exposedBad : le niveau d'une page en clair depuis Internet (avertissement de l'aperçu).
const exposedBad = "bad"

// Messages d'exposition, repris par les tests.
const (
	exposedInternet = "Votre dashboard est joignable en clair depuis Internet : le mot de passe et le cookie de session y passent sans chiffrement, et les passkeys n'y fonctionnent pas."
	exposedPrivate  = "Cette page arrive en HTTP simple depuis un réseau privé : acceptable derrière un VPN chiffré, pas sur un réseau partagé. Les passkeys n'y fonctionnent pas."
	exposedListen   = "Le dashboard écoute aussi sur toutes les interfaces : si son port est ouvert dans le pare-feu, il reste joignable en clair, sans passer par votre proxy ni votre tunnel."
)

// exposureOf décrit l'exposition de la requête r. Seule la connexion elle-même compte : un
// proxy de confiance dit par X-Forwarded-Proto si le visiteur est en HTTPS.
func (s *Server) exposureOf(r *http.Request) exposure {
	e := exposure{
		Listen: s.Listen, Port: listenPort(s.Listen), Host: hostOnly(r.Host), Domain: "argonis.exemple.fr",
		Release: s.Place.Release, CertManager: where.CertManagerIssuer,
	}
	if d, err := s.dashboardHost(r.Context()); err == nil && d != "" {
		e.Domain = d
	}
	e.Ingress = s.Place.IngressUpgrade(e.Domain)
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remote = r.RemoteAddr
	}
	secure := r.TLS != nil
	client := remote
	if netlimit.Trusted(remote, s.TrustedProxies) && r.Header.Get("X-Forwarded-Proto") != "" {
		secure = strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), schemeHTTPS)
		client = s.clientIP(r)
	}
	ip := net.ParseIP(client)
	switch {
	case !secure && ip != nil && !ip.IsLoopback() && !privateIP(ip):
		e.Level, e.Text = exposedBad, exposedInternet
	case !secure && ip != nil && !ip.IsLoopback():
		e.Level, e.Text = "warn", exposedPrivate
	case listensWide(s.Listen) && !s.Place.InPod(): // dans un pod, c'est le Service qui expose
		e.Level, e.Text = "warn", exposedListen
	}
	return e
}

// privateIP : adresse d'un réseau privé, d'un VPN (100.64.0.0/10, Tailscale) ou de lien local.
func privateIP(ip net.IP) bool {
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	_, cgnat, _ := net.ParseCIDR("100.64.0.0/10")
	return cgnat.Contains(ip)
}

// listensWide : l'écoute vaut pour toutes les interfaces, ou pour une adresse publique.
func listensWide(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsUnspecified() || (!ip.IsLoopback() && !privateIP(ip)))
}

// listenPort : le port d'écoute du dashboard, 8484 s'il ne se lit pas.
func listenPort(listen string) string {
	if _, port, err := net.SplitHostPort(listen); err == nil && port != "" && port != "0" {
		return port
	}
	return "8484"
}
