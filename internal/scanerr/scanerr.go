// Package scanerr classe les échecs d'inventaire d'une image : accès refusé, image absente,
// trop lourde, délai dépassé, limite de téléchargements, registre injoignable.
//
// La cause voyage dans le texte de l'erreur, celui qu'un secondaire envoie et que la base
// garde (sources.error) : les connecteurs (internal/kube, internal/docker) et le collecteur
// enveloppent leurs erreurs dans les erreurs repères de ce paquet, dont le texte est donc un
// format stable ; Of le relit. Of reconnaît aussi les messages des versions précédentes, qui
// ne portaient pas encore ces repères : un secondaire pas encore mis à jour est classé aussi.
package scanerr

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
)

// Causes d'un échec (Of, Cause).
const (
	Denied      = "denied"       // le registre refuse les identifiants (ou n'en a reçu aucun)
	Missing     = "missing"      // l'image n'est plus dans le registre (ni sur la machine)
	TooLarge    = "too_large"    // plus de place pour l'exporter
	Timeout     = "timeout"      // analyse ou téléchargement abandonné passé le délai
	RateLimited = "rate_limited" // le registre limite les téléchargements (Docker Hub anonyme)
	Unreachable = "unreachable"  // registre injoignable : nom, réseau ou certificat
	Other       = "other"        // autre échec, dit par son message
)

// Erreurs repères. Leur texte est un format : ne pas le changer sans garder l'ancien dans Of.
var (
	ErrDenied      = errors.New("accès refusé par le registre")
	ErrMissing     = errors.New("image absente du registre")
	ErrTooLarge    = errors.New("image trop lourde : plus de place pour l'exporter")
	ErrTimeout     = errors.New("analyse abandonnée")
	ErrRateLimited = errors.New("limite de téléchargements du registre atteinte")
	ErrUnreachable = errors.New("registre injoignable")
)

var sentinels = []struct {
	cause string
	err   error
}{
	// Le délai d'abord : son message parle aussi d'une image trop lourde pour la mémoire.
	{Timeout, ErrTimeout},
	{TooLarge, ErrTooLarge},
	{RateLimited, ErrRateLimited},
	{Denied, ErrDenied},
	{Missing, ErrMissing},
	{Unreachable, ErrUnreachable},
}

// Messages d'autres versions et des bibliothèques (registre, Docker, réseau), en minuscules,
// par cause, dans l'ordre où les chercher. Les formes sont celles des registres et du réseau
// (« unauthorized: », « pull rate limit »), pas un mot seul qu'un chemin de fichier peut porter.
// Une connexion qui n'aboutit pas (« dial tcp … i/o timeout », poignée TLS trop lente) est un
// registre injoignable, pas une analyse trop longue : cherchée avant le délai.
var legacy = []struct {
	cause   string
	phrases []string
}{
	{Unreachable, []string{"dial tcp", "tls handshake timeout", "no such host", "connection refused", "network is unreachable", "x509:", "tls: failed to verify"}},
	{Timeout, []string{"context deadline exceeded", "i/o timeout", "client.timeout"}},
	{TooLarge, []string{"no space left on device"}},
	{RateLimited, []string{"toomanyrequests", "429 too many requests", "pull rate limit"}},
	{Denied, []string{"refus d'accès de", "unauthorized: ", "401 unauthorized", "403 forbidden", "denied: requested access", "requested access to the resource is denied", "authentication required"}},
	{Missing, []string{"manifest unknown", "manifest_unknown", "no such image", "name_unknown"}},
}

// Of : la cause d'un échec, d'après son message.
func Of(msg string) string {
	if msg == "" {
		return ""
	}
	for _, s := range sentinels {
		if strings.Contains(msg, s.err.Error()) {
			return s.cause
		}
	}
	low := strings.ToLower(msg)
	for _, l := range legacy {
		for _, p := range l.phrases {
			if strings.Contains(low, p) {
				return l.cause
			}
		}
	}
	return Other
}

// Cause : la cause d'une erreur, par sa chaîne d'erreurs, sinon par son message.
func Cause(err error) string {
	if err == nil {
		return ""
	}
	for _, s := range sentinels {
		if errors.Is(err, s.err) {
			return s.cause
		}
	}
	var dns *net.DNSError
	var op *net.OpError
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ENOSPC):
		return TooLarge
	// Une connexion qui n'aboutit pas, même passé un délai (pare-feu qui jette les paquets,
	// poignée TLS trop lente) : le registre est injoignable, l'analyse n'y est pour rien.
	case errors.As(err, &op) && op.Op == "dial", errors.As(err, &dns),
		errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH),
		strings.Contains(strings.ToLower(err.Error()), "tls handshake timeout"):
		return Unreachable
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return Timeout
	}
	return Of(err.Error())
}

// Wrap enveloppe err dans l'erreur repère de sa cause, pour qu'elle se lise encore dans son
// texte (base, secondaires). Une erreur sans cause reconnue, ou déjà repérée, est rendue telle
// quelle.
func Wrap(err error) error {
	c := Cause(err)
	for _, s := range sentinels {
		if s.cause != c {
			continue
		}
		if errors.Is(err, s.err) || strings.Contains(err.Error(), s.err.Error()) {
			return err
		}
		return fmt.Errorf("%w : %w", s.err, err)
	}
	return err
}

// Label : la cause en quelques mots, pour un titre (« accès refusé »).
func Label(cause string) string {
	switch cause {
	case Denied:
		return "accès refusé"
	case Missing:
		return "image absente du registre"
	case TooLarge:
		return "trop lourde pour être exportée"
	case Timeout:
		return "délai dépassé"
	case RateLimited:
		return "limite de téléchargements atteinte"
	case Unreachable:
		return "registre injoignable"
	}
	return "échec de l'analyse"
}
