package services

import (
	"regexp"
	"slices"

	"github.com/LightInn/argonis/internal/report"
)

// Moteur de conteneurs d'une machine. Une base de l'hôte joignable par des conteneurs de la
// même machine ne doit pas être liée à 127.0.0.1 : ils passent par le pont Docker ou le réseau
// des pods. Les cibles conteneur ne suffisent pas à le savoir : sous le chart Helm, les pods
// portent le nom du cluster, pas celui de la machine. La machine le dit elle-même, par ses
// processus (ou, /proc illisible, par ses paquets).
const (
	EngineDocker     = "docker"     // dockerd : pont Docker (172.17.0.1)
	EngineKube       = "kube"       // k3s, rke2, kubelet : réseau des pods
	EngineContainers = "containers" // containerd ou podman seuls
)

// engineExes : nom du processus (comm) → moteur.
var engineExes = map[string]string{
	"dockerd":    EngineDocker,
	"k3s-server": EngineKube, "k3s-agent": EngineKube, "k3s": EngineKube,
	"rke2":       EngineKube,
	"kubelet":    EngineKube,
	"containerd": EngineContainers, "podman": EngineContainers, "conmon": EngineContainers,
}

// enginePackages : paquets d'un moteur (machine dont /proc n'est pas lisible).
var enginePackages = []struct {
	re     *regexp.Regexp
	engine string
}{
	{regexp.MustCompile(`^(kubelet|k3s|rke2-server|rke2-agent)$`), EngineKube},
	{regexp.MustCompile(`^(docker|docker-ce|docker\.io|docker-engine|moby-engine)$`), EngineDocker}, // docker : Arch, Fedora
	{regexp.MustCompile(`^(containerd|containerd\.io|podman)$`), EngineContainers},
}

// Engine : le moteur de conteneurs de la machine ("" : aucun vu). Kubernetes l'emporte sur
// Docker, qui l'emporte sur containerd seul (k3s et Docker font tous deux tourner containerd).
// Les processus décident quand au moins un est reconnu de l'hôte. Sinon (/proc illisible, ou
// espace de montage de PID 1 illisible hors root : aucun processus n'est « de l'hôte »), les
// paquets décident ; une erreur ne peut alors que retirer une commande, jamais couper une
// application.
func Engine(pkgs []report.Package, procs []Process, procOK bool) string {
	best := ""
	pick := func(e string) {
		if engineRank(e) > engineRank(best) {
			best = e
		}
	}
	if procOK && slices.ContainsFunc(procs, func(p Process) bool { return p.Host }) {
		for _, p := range procs {
			if p.Host {
				pick(engineExes[p.Name])
			}
		}
		return best
	}
	for _, p := range pkgs {
		for _, e := range enginePackages {
			if e.re.MatchString(p.Name) {
				pick(e.engine)
			}
		}
	}
	return best
}

func engineRank(e string) int {
	switch e {
	case EngineKube:
		return 3
	case EngineDocker:
		return 2
	case EngineContainers:
		return 1
	}
	return 0
}

// ValidEngine : une valeur reçue d'un secondaire.
func ValidEngine(e string) bool { return e == "" || engineRank(e) > 0 }
