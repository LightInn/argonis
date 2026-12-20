package services

import (
	"net"
	"regexp"
	"strconv"

	"github.com/LightInn/argonis/internal/report"
)

var (
	// Noms de paquets binaires et sources (deb, rpm, apk, pacman) : jamais d'espace ni de
	// caractère que le shell interprète.
	pkgName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)
	// Écosystèmes OSV : « Debian:12 », « Red Hat:enterprise_linux:9 », « Alpine:v3.20 ».
	ecoName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ._:-]{0,63}$`)
	// Version amont, telle que la rend Upstream.
	upstreamName = regexp.MustCompile(`^\d+(\.\d+){0,5}$`)
)

// ValidName : un nom de paquet sûr à écrire dans une commande.
func ValidName(s string) bool { return pkgName.MatchString(s) }

// Valid vérifie un service reçu d'un secondaire : produit du catalogue, paquet du serveur
// reconnu par le catalogue (comme une détection locale), noms de paquets et écosystème sans
// caractère étranger, adresses d'écoute lisibles. Un service qui ne passe pas est rejeté en
// entier : ces noms finissent dans les commandes proposées.
func Valid(s report.Service) bool {
	prod, ok := Lookup(s.Name)
	if !ok || !validPackage(prod, s) {
		return false
	}
	if s.Version != "" && !upstreamName.MatchString(s.Version) {
		return false
	}
	for _, b := range s.Binaries {
		if !ValidName(b) {
			return false
		}
	}
	for _, l := range s.Listen {
		if !validListen(l) {
			return false
		}
	}
	return true
}

// validPackage : paquet du serveur reconnu par le catalogue, source et écosystème sans
// caractère étranger. Un serveur sans paquet (installé à la main) n'a ni source ni binaires ;
// sa version, lue sur le binaire, est vérifiée comme les autres.
func validPackage(prod Product, s report.Service) bool {
	if s.Package == "" {
		return s.Source == "" && s.Ecosystem == "" && len(s.Binaries) == 0
	}
	return prod.Packages.MatchString(s.Package) && ValidName(s.Source) && ecoName.MatchString(s.Ecosystem)
}

// validListen : « hôte:port » avec une adresse IP et un port valides.
func validListen(l string) bool {
	host, port, err := net.SplitHostPort(l)
	if err != nil || net.ParseIP(host) == nil {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n <= 65535
}
