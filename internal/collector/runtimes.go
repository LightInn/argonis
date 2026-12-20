package collector

import (
	"context"
	"fmt"
	"sync"

	"github.com/LightInn/argonis/internal/docker"
)

// Runtimes réunit plusieurs moteurs de la même machine (Docker et le k3s du nœud) en un
// seul : leurs conteneurs sont mis bout à bout, et chaque image est exportée par le moteur
// qui l'a listée.
type Runtimes struct {
	Parts []Runtime

	mu    sync.Mutex
	owner map[string]Runtime // imageID → moteur qui l'exécute
}

// Containers liste les conteneurs de tous les moteurs. Un seul moteur en échec fait échouer
// la liste entière : le rapport dit alors « liste indisponible », et les cibles connues sont
// gardées telles quelles plutôt que celles du moteur muet effacées.
func (m *Runtimes) Containers(ctx context.Context) ([]docker.Container, error) {
	var all []docker.Container
	owner := map[string]Runtime{}
	for _, rt := range m.Parts {
		cs, err := rt.Containers(ctx)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			if _, ok := owner[c.ImageID]; !ok && c.ImageID != "" {
				owner[c.ImageID] = rt
			}
		}
		all = append(all, cs...)
	}
	m.mu.Lock()
	m.owner = owner
	m.mu.Unlock()
	return all, nil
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
