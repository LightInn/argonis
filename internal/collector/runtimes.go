package collector

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/LightInn/argonis/internal/docker"
)

// Runtimes réunit plusieurs moteurs de la même machine (Docker et le k3s du nœud) en un
// seul : leurs conteneurs sont mis bout à bout, et chaque image est exportée par le moteur
// qui l'a listée.
//
// Un conteneur vu par deux moteurs n'est compté qu'une fois : avec k3s lancé en
// `--docker`, Docker liste aussi les conteneurs des pods. Ils sont alors gardés côté pod
// (projet, charge de travail, exposition), et Docker les cède : par identifiant de
// conteneur, et, pour ceux que l'API ne décrit pas (conteneur « pause » du pod, espace de
// noms ignoré), par le label que le kubelet pose sur tout ce qu'il lance.
type Runtimes struct {
	Parts []Runtime

	mu    sync.Mutex
	owner map[string]Runtime // imageID → moteur qui l'exécute
	parts []partResult       // ce que chaque moteur a donné à la dernière liste (sources.go)
}

// kubeletPodLabel : posé par le kubelet sur chaque conteneur d'un pod qu'il lance par Docker.
const kubeletPodLabel = "io.kubernetes.pod.uid"

// nodeLocal : un moteur qui lit les pods de ce nœud par l'API du cluster.
type nodeLocal interface{ NodeLocal() bool }

// warner : un moteur qui a des problèmes non bloquants à joindre au rapport.
type warner interface{ Warnings() []string }

// Containers liste les conteneurs de tous les moteurs. Un seul moteur en échec fait échouer
// la liste entière : le rapport dit alors « liste indisponible », et les cibles connues sont
// gardées telles quelles plutôt que celles du moteur muet effacées. Les autres moteurs sont
// listés quand même, pour que le relevé par source dise lequel s'est tu.
func (m *Runtimes) Containers(ctx context.Context) ([]docker.Container, error) {
	var all []docker.Container
	var from []int // moteur de chaque conteneur de all (indice dans m.Parts)
	parts := make([]partResult, len(m.Parts))
	pods := false // un moteur lit les pods de ce nœud
	var first error
	for i, rt := range m.Parts {
		cs, err := rt.Containers(ctx)
		parts[i] = partResult{rt: rt, err: err}
		if err != nil {
			first = cmp.Or(first, err)
			continue
		}
		nl, ok := rt.(nodeLocal)
		pods = pods || (ok && nl.NodeLocal())
		all = append(all, cs...)
		from = append(from, slices.Repeat([]int{i}, len(cs))...)
	}
	keep := podKept(all, pods)
	out := make([]docker.Container, 0, len(all))
	owner := map[string]Runtime{}
	for i, c := range all {
		if !keep(c) {
			continue
		}
		out = append(out, c)
		parts[from[i]].n++
		if _, seen := owner[c.ImageID]; !seen && c.ImageID != "" {
			owner[c.ImageID] = m.Parts[from[i]]
		}
	}
	m.mu.Lock()
	m.parts = parts
	if first == nil {
		m.owner = owner
	}
	m.mu.Unlock()
	if first != nil {
		return nil, m.frozen(first)
	}
	return out, nil
}

// frozen dit, quand la machine a plusieurs moteurs, que l'échec de l'un fige aussi les autres.
func (m *Runtimes) frozen(err error) error {
	if len(m.Parts) < 2 {
		return err
	}
	return fmt.Errorf("%w ; liste des conteneurs gardée telle quelle pour tous les moteurs de la machine, Docker compris, jusqu'au retour de celui-ci", err)
}

// podKept dit quels conteneurs garder : sans moteur de pods, tous ; sinon, pas ceux de
// Docker que décrit déjà un pod.
func podKept(all []docker.Container, pods bool) func(docker.Container) bool {
	if !pods {
		return func(docker.Container) bool { return true }
	}
	claimed := map[string]bool{}
	for _, c := range all {
		for _, id := range c.RuntimeIDs {
			claimed[id] = true
		}
	}
	return func(c docker.Container) bool {
		return c.Pod || (!claimed[c.ID] && c.Labels[kubeletPodLabel] == "")
	}
}

// Warnings rend les avertissements des moteurs.
func (m *Runtimes) Warnings() []string {
	var out []string
	for _, rt := range m.Parts {
		if w, ok := rt.(warner); ok {
			out = append(out, w.Warnings()...)
		}
	}
	return out
}

// SaveImage exporte l'image par le moteur qui l'a listée.
func (m *Runtimes) SaveImage(ctx context.Context, imageID, dir string) (string, error) {
	m.mu.Lock()
	rt := m.owner[imageID]
	m.mu.Unlock()
	if rt == nil {
		return "", fmt.Errorf("image %s inconnue des moteurs de conteneurs", imageID)
	}
	return rt.SaveImage(ctx, imageID, dir)
}
