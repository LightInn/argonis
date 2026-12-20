package remote

import (
	"context"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Service est un service installé directement sur une machine (champ ajouté en v0.11) :
// base de données, serveur web, cache… reconnu par ses paquets et ses processus.
type Service struct {
	Name     string   `json:"name"`     // postgresql, mariadb, mysql, mongodb, redis, valkey, memcached, nginx, apache, haproxy, openssh
	Label    string   `json:"label"`    // nom affiché
	Category string   `json:"category"` // db, cache, web, proxy, ssh
	Version  string   `json:"version"`  // version amont installée ("" : inconnue, serveur installé hors paquets)
	Package  string   `json:"package"`  // paquet binaire du serveur
	State    string   `json:"state"`    // running, stopped ou "" (inconnu)
	Listen   []string `json:"listen"`   // adresses TCP en écoute
	Public   bool     `json:"public"`   // écoute sur toutes les interfaces ou une adresse publique : ses failles sont exposées
	Vendor   bool     `json:"vendor"`   // paquet du dépôt de l'éditeur, hors distribution
	Branch   string   `json:"branch"`   // branche (« 15 », « 7.0 »)
	// Fin de support (endoflife.date ; absents quand la source est coupée ou ne connaît pas la branche).
	Latest string `json:"latest,omitempty"` // dernière version publiée de la branche
	EOL    string `json:"eol,omitempty"`    // fin de support de la branche (AAAA-MM-JJ)
	Ended  bool   `json:"ended,omitempty"`  // la branche n'est plus maintenue par l'éditeur
	// Serveur sans paquet : son binaire, et d'où vient sa version (« path », « binary »).
	Exe         string `json:"exe,omitempty"`
	VersionFrom string `json:"version_from,omitempty"`
}

// ActionService : le service d'un geste `service` (champ ajouté en v0.11).
type ActionService struct {
	Name    string   `json:"name"`
	Label   string   `json:"label"`
	Version string   `json:"version"`
	Branch  string   `json:"branch"`
	Latest  string   `json:"latest,omitempty"`
	EOL     string   `json:"eol,omitempty"`
	Ended   bool     `json:"ended"`   // branche plus maintenue par l'éditeur
	Migrate bool     `json:"migrate"` // le geste est une migration vers une branche maintenue (pas de commande)
	Vendor  bool     `json:"vendor"`
	Public  bool     `json:"public"`
	State   string   `json:"state"`
	Ports   []string `json:"ports"`
	// Serveur sans paquet (installé à la main) : pas de commande ; version inconnue quand
	// Version est vide.
	Unpackaged  bool   `json:"unpackaged,omitempty"`
	Exe         string `json:"exe,omitempty"`
	VersionFrom string `json:"version_from,omitempty"`
}

func date(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.DateOnly)
}

// ServicesOf convertit les services d'une machine.
func ServicesOf(hs []store.HostService) []Service {
	out := make([]Service, 0, len(hs))
	for _, h := range hs {
		out = append(out, Service{
			Name: h.Name, Label: h.Label, Category: h.Category, Version: h.Version, Package: h.Package, State: h.State,
			Listen: nonNil(h.Listen), Public: h.Public, Vendor: h.Vendor, Branch: h.Branch,
			Latest: h.Latest, EOL: date(h.EOL), Ended: h.Ended, Exe: h.Exe, VersionFrom: h.VersionFrom,
		})
	}
	return out
}

func actionServiceOf(s *store.ActionService) *ActionService {
	if s == nil {
		return nil
	}
	return &ActionService{
		Name: s.Name, Label: s.Label, Version: s.Version, Branch: s.Branch, Latest: s.Latest, EOL: date(s.EOL), Ended: s.Ended,
		Migrate: s.Migrate, Vendor: s.Vendor, Public: s.Public, State: s.State, Ports: nonNil(s.Ports),
		Unpackaged: s.Unpackaged, Exe: s.Exe, VersionFrom: s.VersionFrom,
	}
}

// addServices ajoute aux machines leurs services.
func addServices(ctx context.Context, st *store.Store, targets []Target) error {
	for i := range targets {
		if targets[i].Kind != store.KindHost {
			continue
		}
		hs, err := st.HostServices(ctx, targets[i].ID)
		if err != nil {
			return err
		}
		if len(hs) > 0 {
			targets[i].Services = ServicesOf(hs)
		}
	}
	return nil
}
