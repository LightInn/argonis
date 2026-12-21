package scanerr

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"syscall"
	"testing"
)

// Les messages réels, d'aujourd'hui et des versions qui ne portaient pas encore de repère :
// un secondaire pas encore mis à jour est classé aussi.
func TestOf(t *testing.T) {
	for msg, want := range map[string]string{
		// Avant les repères (kube, collecteur, Docker, registres).
		"refus d'accès de harbor.exemple.fr : aucun identifiant accepté (imagePullSecrets, registries.yaml de k3s ou ~/.docker/config.json) pour harbor.exemple.fr/app/web@sha256:ab : GET https://harbor.exemple.fr/v2/: UNAUTHORIZED: unauthorized to access repository": Denied,
		"image absente du registre : ghcr.io/moi/app@sha256:ab (retirée du registre, nettoyée ou chargée à la main) : MANIFEST_UNKNOWN":                                                                                                                                    Missing,
		"analyse abandonnée après 20m0s (image trop lourde pour la mémoire allouée au service, ou export bloqué)":                                                                                                                                                          Timeout,
		"docker: export de sha256:ab: write /var/lib/argonis/tmp/argonis-image-1.tar: no space left on device":                                                                                                                                                             TooLarge,
		"téléchargement de docker.io/library/nginx:1.27 : GET https://index.docker.io/v2/library/nginx/manifests/1.27: TOOMANYREQUESTS: You have reached your pull rate limit":                                                                                             RateLimited,
		"téléchargement de registry.lan/app:1 : Get \"https://registry.lan/v2/\": dial tcp: lookup registry.lan: no such host":                                                                                                                                             Unreachable,
		"téléchargement de registry.lan/app:1 : Get \"https://registry.lan/v2/\": tls: failed to verify certificate: x509: certificate signed by unknown authority":                                                                                                        Unreachable,
		"Error response from daemon: No such image: sha256:ab": Missing,
		// Une connexion qui n'aboutit pas : le registre, pas l'analyse.
		"téléchargement de harbor.exemple.fr/app:1 : Get \"https://harbor.exemple.fr/v2/\": dial tcp 10.0.0.5:443: i/o timeout": Unreachable,
		"téléchargement de harbor.exemple.fr/app:1 : Get \"https://harbor.exemple.fr/v2/\": net/http: TLS handshake timeout":    Unreachable,
		"téléchargement de app:1 : Get \"https://harbor.exemple.fr/v2/app/blobs/sha256:ab\": read tcp: i/o timeout":             Timeout,
		// Un mot seul dans un chemin ne dit rien.
		"scalibr: node_modules/unauthorized-handler/package.json : JSON invalide":                        Other,
		"scalibr: /srv/x: permission denied: lecture":                                                    Other,
		"scalibr: site-packages/rate limiter/__init__.py illisible":                                      Other,
		"GET https://ghcr.io/v2/moi/app/manifests/1: DENIED: requested access to the resource is denied": Denied,
		"scalibr: fichier illisible":                                                                     Other,
		"":                                                                                               "",
		// Avec les repères.
		ErrDenied.Error() + " : refus d'accès de harbor.exemple.fr": Denied,
		ErrRateLimited.Error() + " : docker.io":                     RateLimited,
	} {
		if got := Of(msg); got != want {
			t.Errorf("%q : %s, attendu %s", msg, got, want)
		}
	}
}

// Cause lit la chaîne d'erreurs avant le texte ; Wrap met le repère dans le texte, une fois.
func TestCauseAndWrap(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("export : %w", &fs.PathError{Op: "write", Path: "/tmp/x", Err: syscall.ENOSPC}), TooLarge},
		{fmt.Errorf("téléchargement : %w", context.DeadlineExceeded), Timeout},
		{fmt.Errorf("téléchargement : %w", &net.DNSError{Err: "no such host", Name: "registry.lan"}), Unreachable},
		{fmt.Errorf("x : %w", syscall.ECONNREFUSED), Unreachable},
		{fmt.Errorf("téléchargement : %w", &net.OpError{Op: "dial", Net: "tcp", Err: timeoutError{}}), Unreachable},
		{fmt.Errorf("%w : harbor", ErrDenied), Denied},
		{errors.New("autre chose"), Other},
	} {
		if got := Cause(c.err); got != c.want {
			t.Errorf("%v : %s, attendu %s", c.err, got, c.want)
		}
		w := Wrap(c.err)
		if got := Of(w.Error()); got != c.want {
			t.Errorf("après Wrap, %q se lit %s, attendu %s", w, got, c.want)
		}
		if Wrap(w).Error() != w.Error() {
			t.Errorf("Wrap deux fois : %q", Wrap(w))
		}
	}
	if err := Wrap(fmt.Errorf("%w : x", ErrDenied)); err.Error() != "accès refusé par le registre : x" {
		t.Errorf("déjà repérée : %q", err)
	}
	if err := Wrap(fmt.Errorf("x : %w", context.DeadlineExceeded)); !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("le repère s'ajoute sans perdre la cause : %v", err)
	}
}

// timeoutError : un délai réseau (net.Error), comme celui d'une connexion jetée par un pare-feu.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
