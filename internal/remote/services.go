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
	Public   bool     `json:"public"`   // écoute sur toutes les interfaces ou une adresse publique
	// PublicUnsure : public, sur une machine sans adresse publique (hors cloud à NAT 1:1) :
	// le geste de sa base est « Vérifier » plutôt que « Fermer », et ses failles ne sont pas
	// exposées (ni bonus, ni urgence, ni alerte).
	PublicUnsure bool `json:"public_unsure,omitempty"`
	// Reach (champ ajouté) : la joignabilité, la même que dit le dashboard (store.Reach) :
	// « internet » (ouvert sur Internet, failles exposées), « check » (toutes les interfaces
	// d'une machine sans adresse publique : à vérifier), « local », absent s'il n'écoute pas.
	Reach  string `json:"reach,omitempty"`
	Vendor bool   `json:"vendor"` // paquet du dépôt de l'éditeur, hors distribution
	Branch string `json:"branch"` // branche (« 15 », « 7.0 »)
	// Fin de support (endoflife.date ; absents quand la source est coupée ou ne connaît pas la branche).
	Latest string `json:"latest,omitempty"` // dernière version publiée de la branche
	EOL    string `json:"eol,omitempty"`    // fin de support de la branche (AAAA-MM-JJ)
	Ended  bool   `json:"ended,omitempty"`  // la branche n'est plus maintenue par l'éditeur
	// Serveur sans paquet : son binaire, et d'où vient sa version (« path », « binary »).
	Exe         string `json:"exe,omitempty"`
	VersionFrom string `json:"version_from,omitempty"`
	// D'un regard (champs ajoutés) : il tourne, n'écoute qu'en local, a une version plus
	// récente publiée dans sa branche ; ses failles ouvertes pertinentes, dont urgentes ou
	// exploitées, et la plus haute priorité.
	Running   bool `json:"running"`
	LocalOnly bool `json:"local_only"`
	Behind    bool `json:"behind"`
	Vulns     int  `json:"vulns"`
	Urgent    int  `json:"urgent"`
	Priority  int  `json:"priority"`
	// Réglages dangereux lus dans sa configuration (champ ajouté), sans aucune valeur.
	Risks []ServiceRisk `json:"risks,omitempty"`
	// Backup : la sauvegarde de la base trouvée sur la machine (champ ajouté) ; absent : non
	// cherchée (produit non couvert, collecteur plus ancien) ; found faux : aucune trouvée.
	Backup *ServiceBackup `json:"backup,omitempty"`
}

// ServiceBackup : où la sauvegarde d'une base a été trouvée (champ ajouté).
type ServiceBackup struct {
	Found bool   `json:"found"`
	Tool  string `json:"tool,omitempty"` // pgbackrest, wal-g, barman, borgmatic, restic, pg_dump…, dump (fichier récent)
	File  string `json:"file,omitempty"` // tâche, configuration ou dump qui le dit
}

// backupOf : la sauvegarde relevée d'un service (nil : non cherchée).
func backupOf(h store.HostService) *ServiceBackup {
	if h.Backup == nil {
		return nil
	}
	return &ServiceBackup{Found: h.Backup.Found, Tool: h.Backup.Tool, File: h.Backup.File}
}

// ServiceRisk : un réglage dangereux constaté (champ ajouté). File vide : la ligne de commande
// du processus ; Line 0 : le réglage manque au fichier, sa valeur par défaut s'applique.
type ServiceRisk struct {
	Code  string `json:"code"`  // no_password, no_auth, trust_remote, skip_grants
	Label string `json:"label"` // « sans mot de passe »
	Text  string `json:"text"`  // ce que le réglage permet
	Fix   string `json:"fix"`   // comment le corriger
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
	Basis string `json:"basis"` // detected : lu dans la configuration
}

func risksOf(rs []store.ServiceRisk) []ServiceRisk {
	if len(rs) == 0 {
		return nil
	}
	out := make([]ServiceRisk, 0, len(rs))
	for _, r := range rs {
		out = append(out, ServiceRisk{Code: r.Code, Label: r.Label, Text: r.Text, Fix: r.Fix, File: r.File, Line: r.Line, Basis: r.Basis})
	}
	return out
}

// ServicesSummary : les services d'une machine, comptés (champ ajouté).
type ServicesSummary struct {
	Total          int `json:"total"`
	Running        int `json:"running"`
	Public         int `json:"public"`   // internet + to_check
	Internet       int `json:"internet"` // champ ajouté : ouverts sur Internet (reach « internet »)
	ToCheck        int `json:"to_check"` // champ ajouté : à vérifier (reach « check »)
	Behind         int `json:"behind"`
	Ended          int `json:"ended"`
	UnknownVersion int `json:"unknown_version"`
	Vulnerable     int `json:"vulnerable"`
	Risky          int `json:"risky"` // champ ajouté : un réglage dangereux constaté
}

// ActionService : le service d'un geste `service` (champ ajouté en v0.11).
type ActionService struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Version string `json:"version"`
	Branch  string `json:"branch"`
	Latest  string `json:"latest,omitempty"`
	EOL     string `json:"eol,omitempty"`
	Ended   bool   `json:"ended"`   // branche plus maintenue par l'éditeur
	Migrate bool   `json:"migrate"` // le geste est une migration vers une branche maintenue (commande : la sauvegarde)
	Vendor  bool   `json:"vendor"`
	Public  bool   `json:"public"`
	// Admin (champ ajouté) : geste `expose` d'une interface d'administration (tableau de bord de
	// Coolify, API Docker…) plutôt que d'une base ; Name est alors son identifiant (« coolify »).
	Admin bool     `json:"admin,omitempty"`
	Reach string   `json:"reach,omitempty"` // champ ajouté : comme Service.Reach
	State string   `json:"state"`
	Ports []string `json:"ports"`
	// Serveur sans paquet (installé à la main) : pas de commande ; version inconnue quand
	// Version est vide.
	Unpackaged  bool   `json:"unpackaged,omitempty"`
	Exe         string `json:"exe,omitempty"`
	VersionFrom string `json:"version_from,omitempty"`
	// Réglages dangereux constatés (gestes expose et harden ; champ ajouté).
	Risks []ServiceRisk `json:"risks,omitempty"`
}

func date(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.DateOnly)
}

// ServicesOf convertit les services d'une machine et leur compte (nil, nil sans service).
func ServicesOf(v store.HostServicesView) ([]Service, *ServicesSummary) {
	if len(v.List) == 0 {
		return nil, nil
	}
	out := make([]Service, 0, len(v.List))
	for _, x := range v.List {
		h := x.HostService
		out = append(out, Service{
			Name: h.Name, Label: h.Label, Category: h.Category, Version: h.Version, Package: h.Package, State: h.State,
			Listen: nonNil(h.Listen), Public: h.Public, PublicUnsure: h.Unsure, Reach: h.Reach(), Vendor: h.Vendor, Branch: h.Branch,
			Latest: h.Latest, EOL: date(h.EOL), Ended: h.Ended, Exe: h.Exe, VersionFrom: h.VersionFrom,
			Running: h.Running(), LocalOnly: h.LocalOnly(), Behind: h.Behind(), Vulns: x.Vulns, Urgent: x.Urgent, Priority: x.Priority,
			Risks: risksOf(h.Risks()), Backup: backupOf(h),
		})
	}
	s := v.Summary
	return out, &ServicesSummary{
		Total: s.Total, Running: s.Running, Public: s.Public, Internet: s.Internet, ToCheck: s.ToCheck, Behind: s.Behind, Ended: s.Ended,
		UnknownVersion: s.UnknownVersion, Vulnerable: s.Vulnerable, Risky: s.Risky,
	}
}

func actionServiceOf(s *store.ActionService) *ActionService {
	if s == nil {
		return nil
	}
	return &ActionService{
		Name: s.Name, Label: s.Label, Version: s.Version, Branch: s.Branch, Latest: s.Latest, EOL: date(s.EOL), Ended: s.Ended,
		Migrate: s.Migrate, Vendor: s.Vendor, Public: s.Public, Admin: s.Admin, Reach: s.Reach, State: s.State, Ports: nonNil(s.Ports),
		Unpackaged: s.Unpackaged, Exe: s.Exe, VersionFrom: s.VersionFrom, Risks: risksOf(s.Risks),
	}
}

// addServices ajoute aux machines leurs services.
func addServices(ctx context.Context, st *store.Store, targets []Target) error {
	for i := range targets {
		if targets[i].Kind != store.KindHost {
			continue
		}
		v, err := st.HostServicesView(ctx, targets[i].ID)
		if err != nil {
			return err
		}
		targets[i].Services, targets[i].ServicesSummary = ServicesOf(v)
	}
	return nil
}
