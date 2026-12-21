package store

import (
	"context"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/services"
)

// La fiche d'une machine répond d'un regard : quels services tournent ici, lesquels sont
// ouverts sur Internet ou à vérifier (reach.go), lesquels sont en retard (version plus récente publiée, failles) ou en
// fin de support.

// ServiceView : un service et ce que ses failles en disent.
type ServiceView struct {
	HostService

	// Failles ouvertes pertinentes rangées sous ce service (non écartées par le suivi), dont
	// urgentes ou exploitées, et la plus haute priorité. Celles d'un paquet du service que la
	// pertinence range en bruit (service arrêté, local) ne comptent pas.
	Vulns    int
	Urgent   int
	Priority int
}

// ServicesSummary : les services d'une machine, comptés.
type ServicesSummary struct {
	Total          int
	Running        int // tournent
	Public         int // écoutent sur toutes les interfaces ou une adresse publique : Internet + ToCheck
	Internet       int // dont ouverts sur Internet (ReachInternet)
	ToCheck        int // dont à vérifier : machine sans adresse publique (ReachCheck)
	Behind         int // une version plus récente de leur branche est publiée (branche maintenue)
	Ended          int // branche plus maintenue (comptés là, pas en retard)
	UnknownVersion int // version inconnue (installés hors paquets)
	Vulnerable     int // ont au moins une faille ouverte pertinente
	Risky          int // un réglage dangereux constaté dans leur configuration
}

// HostServicesView : les services d'une machine, dans l'ordre du catalogue, et leur compte.
type HostServicesView struct {
	List    []ServiceView
	Summary ServicesSummary
}

// Running : le service tourne.
func (h HostService) Running() bool { return h.State == services.StateRunning }

// LocalOnly : le service tourne et n'écoute que sur la boucle locale.
func (h HostService) LocalOnly() bool { return h.Running() && services.LoopbackOnly(h.Listen) }

// HostServicesView : les services d'une machine (cible hôte présente) et leurs failles.
func (s *Store) HostServicesView(ctx context.Context, targetID string) (HostServicesView, error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return HostServicesView{}, err
	}
	return sn.servicesView(targetID, time.Now()), nil
}

func (sn *snapshot) servicesView(targetID string, now time.Time) HostServicesView {
	hs := sn.services[targetID]
	if len(hs) == 0 {
		return HostServicesView{}
	}
	v := HostServicesView{List: make([]ServiceView, len(hs))}
	seen := make([]map[string]bool, len(hs))
	for i := range hs {
		v.List[i].HostService = hs[i]
		seen[i] = map[string]bool{}
	}
	for _, idx := range sn.byTarget[targetID] {
		f := &sn.findings[idx]
		if f.Relevance != relevance.Relevant || dismissedAt(f, now) {
			continue
		}
		h := serviceOf(sn.services, f)
		if h == nil {
			continue
		}
		i := indexOf(hs, h)
		if i < 0 || seen[i][f.VulnID] {
			continue
		}
		seen[i][f.VulnID] = true
		x := &v.List[i]
		x.Vulns++
		if f.KEV || PriorityLevel(f.Priority) == PriorityUrgent {
			x.Urgent++
		}
		x.Priority = max(x.Priority, f.Priority)
	}
	for i := range v.List {
		addService(&v.Summary, &v.List[i])
	}
	return v
}

// indexOf : la place d'un service (pointeur rendu par serviceOf) dans la liste de sa machine.
func indexOf(hs []HostService, h *HostService) int {
	for i := range hs {
		if &hs[i] == h {
			return i
		}
	}
	return -1
}

// addService compte un service dans le résumé de sa machine.
func addService(s *ServicesSummary, x *ServiceView) {
	s.Total++
	if x.Running() {
		s.Running++
	}
	switch x.Reach() {
	case ReachInternet:
		s.Public++
		s.Internet++
	case ReachCheck:
		s.Public++
		s.ToCheck++
	}
	if x.Ended {
		s.Ended++
	} else if x.Behind() {
		s.Behind++
	}
	if x.Version == "" {
		s.UnknownVersion++
	}
	if x.Vulns > 0 {
		s.Vulnerable++
	}
	if x.Config != nil && len(x.Config.Risks) > 0 {
		s.Risky++
	}
}
