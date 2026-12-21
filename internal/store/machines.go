package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/LightInn/argonis/internal/report"
)

// Vue de flotte : une ligne par machine, pour répondre d'un regard à « quelle machine demande
// quelque chose aujourd'hui ». Rien n'y est calculé qui ne le soit ailleurs : rôle et dernière
// nouvelle viennent des machines enregistrées, gestes du plan d'action, état d'intrusion du
// contrôle quotidien.

// Rôles d'une machine dans la vue de flotte.
const (
	MachinePrimary   = "principal"
	MachineSecondary = "secondaire"
	MachineIncus     = "instance Incus"
	MachineProxmox   = "conteneur LXC Proxmox"
)

// Machine : une machine de la flotte, ce qu'elle porte et ce qu'elle demande.
type Machine struct {
	Name     string
	Role     string   // MachinePrimary, MachineSecondary, MachineIncus, MachineProxmox
	Clusters []string // clusters Kubernetes dont elle porte des pods (nœud de cluster)
	Kube     bool     // elle porte des pods, cluster nommé ou non
	// WholeCluster : elle lit tout un cluster depuis un pod (chart Helm, principal ou secondaire),
	// ce n'est pas un nœud. Son cluster est dans Clusters.
	WholeCluster bool
	Folders      []string // dossiers de ses cibles ("" : des cibles sans dossier)
	Targets      int
	HostID       string    // sa cible hôte ("" : vue seulement par ses conteneurs ou ses pods)
	Known        bool      // enregistrée (sinon : vue seulement par ses cibles, sans nouvelle connue)
	LastSeen     time.Time // dernière nouvelle (zéro : jamais)
	Silent       bool      // n'a rien envoyé depuis trop longtemps
	Gestes       int       // gestes utiles qui touchent une de ses cibles
	Urgent       int       // dont urgents
	// Intrusion : état du contrôle d'intrusion (StateWatch…, "" : jamais contrôlée ici).
	Intrusion string
	Signals   int // signaux d'intrusion ouverts ou en cours
	// Unwatched : nœud d'un cluster sans Argonis, ses pods ne sont vus par personne (kube_coverage.go).
	Unwatched bool
}

// Rank : 0 le plus pressant. Intrusion en cours, puis silence (on ne sait plus rien), puis
// gestes urgents, puis gestes, puis contrôle d'intrusion à reprendre ou nœud sans Argonis, puis
// le reste.
func (m Machine) Rank() int {
	switch {
	case m.Intrusion == StateWatch:
		return 0
	case m.Silent:
		return 1
	case m.Urgent > 0:
		return 2
	case m.Gestes > 0:
		return 3
	case m.Intrusion == StateUnverified || m.Intrusion == StatePending || m.Unwatched:
		return 4
	}
	return 5
}

// Needs : la machine demande quelque chose (tout sauf le dernier rang).
func (m Machine) Needs() bool { return m.Rank() < 5 }

// Machines donne la flotte, la plus pressante d'abord. Restreint à un dossier (WithFolder),
// seules les machines qui portent une cible du dossier, et seuls ses gestes.
func (s *Store) Machines(ctx context.Context, now time.Time) ([]Machine, error) {
	ov, err := s.Overview(ctx)
	if err != nil {
		return nil, err
	}
	plan, err := s.Actions(ctx, "", "")
	if err != nil {
		return nil, err
	}
	nodes, err := s.Nodes(ctx, ScopeOf(ctx))
	if err != nil {
		return nil, err
	}
	by := map[string]*Machine{}
	var order []string
	get := func(name string) *Machine {
		m := by[name]
		if m == nil {
			m = &Machine{Name: name, Role: MachinePrimary}
			by[name] = m
			order = append(order, name)
		}
		return m
	}
	scoped := FolderScope(ctx) != "" || LabelScope(ctx) != ""
	for _, t := range ov.Targets {
		addTarget(get(t.Node), &t.Target, t.Folder)
	}
	for _, n := range nodes {
		if !n.Revoked && (!scoped || by[n.Name] != nil) {
			addNode(get(n.Name), n, now)
		}
	}
	if err := s.addClusters(ctx, by, &order, scoped); err != nil {
		return nil, err
	}
	countGestures(by, plan.Actions)
	if err := s.addIntrusion(ctx, by, now); err != nil {
		return nil, err
	}
	out := make([]Machine, 0, len(order))
	for _, name := range order {
		out = append(out, *by[name])
	}
	slices.SortStableFunc(out, compareMachines)
	return out, nil
}

// addNode : ce que l'enregistrement de la machine dit d'elle.
func addNode(m *Machine, n Node, now time.Time) {
	m.Known, m.LastSeen, m.Silent = true, n.LastSeen, n.Silent(now)
	if n.Role == RoleSecondary {
		m.Role = MachineSecondary
	}
}

// addTarget compte une cible de la machine : son dossier, ses pods, le rôle d'une instance.
func addTarget(m *Machine, t *Target, folder string) {
	m.Targets++
	if t.Kind == KindHost {
		m.HostID = t.ID
	}
	if !slices.Contains(m.Folders, folder) {
		m.Folders = append(m.Folders, folder)
	}
	d := t.Deploy
	if d == nil {
		return
	}
	switch {
	case d.Runtime == report.RuntimeKube:
		m.Kube = true
		if c := ClusterOf(d); c != "" && !slices.Contains(m.Clusters, c) {
			m.Clusters = append(m.Clusters, c)
		}
	case t.Kind == KindHost && d.Manager == report.ManagerIncus:
		m.Role = MachineIncus
	case t.Kind == KindHost && d.Manager == report.ManagerProxmox:
		m.Role = MachineProxmox
	}
}

// addClusters : ce que les machines disent des clusters, pods lus en entier depuis un pod
// (addWholeClusters) et nœuds sans Argonis (addUnwatched).
func (s *Store) addClusters(ctx context.Context, by map[string]*Machine, order *[]string, scoped bool) error {
	if err := s.addWholeClusters(ctx, by); err != nil {
		return err
	}
	return s.addUnwatched(ctx, by, order, scoped)
}

// addWholeClusters marque les machines qui lisent tout un cluster depuis un pod : celles dont
// le dernier inventaire ne dit pas de nœud (kube_coverage).
func (s *Store) addWholeClusters(ctx context.Context, by map[string]*Machine) error {
	return s.each(ctx, `SELECT reporter, cluster FROM kube_coverage WHERE node = ''`, func(r *sql.Rows) error {
		var name, cluster string
		if err := r.Scan(&name, &cluster); err != nil {
			return err
		}
		if m := by[name]; m != nil {
			m.WholeCluster, m.Kube = true, true
			if !slices.Contains(m.Clusters, cluster) {
				m.Clusters = append(m.Clusters, cluster)
			}
		}
		return nil
	})
}

// countGestures compte chaque geste utile une fois par machine qu'il touche.
func countGestures(by map[string]*Machine, actions []Action) {
	for _, a := range actions {
		if a.Relevant == 0 {
			continue
		}
		seen := map[string]bool{}
		for _, t := range a.Targets {
			m := by[t.Node]
			if m == nil || seen[t.Node] {
				continue
			}
			seen[t.Node] = true
			m.Gestes++
			if a.Urgent {
				m.Urgent++
			}
		}
	}
}

// addIntrusion pose l'état du contrôle d'intrusion des machines qui en ont un.
func (s *Store) addIntrusion(ctx context.Context, by map[string]*Machine, now time.Time) error {
	ins, err := s.IntrusionNodes(ctx, ScopeOf(ctx))
	if err != nil || len(ins) == 0 {
		return err
	}
	sigs, err := s.IntrusionSignals(ctx, ScopeOf(ctx), "", false)
	if err != nil {
		return err
	}
	active := map[string]int{}
	for _, g := range sigs {
		if !g.Closed && (g.Status == StatusOpen || g.Status == "in_progress") {
			active[g.Node]++
		}
	}
	for _, n := range ins {
		if m := by[n.Node]; m != nil {
			m.Signals = active[n.Node]
			m.Intrusion = n.State(m.Signals, now)
		}
	}
	return nil
}

func compareMachines(a, b Machine) int {
	return cmp.Or(cmp.Compare(a.Rank(), b.Rank()), cmp.Compare(b.Urgent, a.Urgent), cmp.Compare(b.Gestes, a.Gestes),
		cmp.Compare(b.Signals, a.Signals), cmp.Compare(a.Name, b.Name))
}
