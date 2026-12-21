package kube

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/services"
)

// Par où se joint un pod publié (issue 36).
//
// Un Service NodePort ouvre son port sur chaque nœud, un LoadBalancer aussi, plus l'adresse de
// son répartiteur ; un hostPort ouvre le port sur le nœud du pod. Que ce port soit joignable
// d'Internet dépend de ces adresses : sur des nœuds aux adresses privées (VM derrière le NAT
// d'Incus, réseau local), il ne l'est que par une redirection. Le connecteur rend donc, avec les
// ports publiés d'un pod, les adresses par lesquelles ils se joignent (docker.Container.Addresses) ;
// le store n'en conclut « ouvert sur Internet » que si l'une est publique.
//
// Inconnues (nil) dès qu'un doute subsiste, et l'adresse d'écoute fait alors foi comme avant :
// nœuds illisibles (identité d'un agent, chart sans droit sur les nœuds), nœud d'un fournisseur
// de cloud (providerID : son adresse publique n'est pas sur le nœud), adresse donnée par un nom
// (ExternalDNS, répartiteur nommé), publication par une Ingress.

// nodeAddrs : les adresses de chaque nœud par nom, et toutes réunies ; ok faux : inconnues.
type nodeAddrs struct {
	ok     bool
	byNode map[string][]string
	all    []string
}

// addrs : les adresses IP du nœud (InternalIP, ExternalIP) ; nil s'il est d'un fournisseur de
// cloud, qu'une adresse est un nom (ExternalDNS) ou qu'il n'en donne aucune.
func (n *nodeItem) addrs() []string {
	if scheme, _, ok := strings.Cut(n.Spec.ProviderID, "://"); ok && !slices.Contains(localProviders, scheme) {
		return nil
	}
	var out []string
	for _, a := range n.Status.Addresses {
		switch a.Type {
		case "InternalIP", "ExternalIP":
			out = append(out, a.Address)
		case "ExternalDNS":
			return nil
		}
	}
	return out
}

// localProviders : les providerID posés par une distribution, pas par un fournisseur de cloud.
var localProviders = strings.Fields("k3s rke2 kind kwok")

// readNodeAddrs lit les adresses des nœuds (InternalIP, ExternalIP). Une page en erreur, un nœud
// de cloud ou une adresse par nom rendent tout inconnu : une liste partielle pourrait taire la
// seule adresse publique.
func (c *Client) readNodeAddrs(ctx context.Context) nodeAddrs {
	if c.KubeletIdentity {
		return nodeAddrs{} // un kubelet ne lit que son propre nœud
	}
	ns, complete := c.nodes(ctx)
	if !complete {
		return nodeAddrs{}
	}
	out := nodeAddrs{byNode: map[string][]string{}}
	for i := range ns {
		addrs := ns[i].addrs()
		if addrs == nil {
			return nodeAddrs{}
		}
		out.byNode[ns[i].Metadata.Name] = addrs
		out.all = append(out.all, addrs...)
	}
	out.ok = len(out.byNode) > 0
	out.all = cleanAddrs(out.all)
	return out
}

// cleanAddrs : des adresses valides, sans doublon, les publiques d'abord, bornées à
// services.MaxAddrs (la borne ne coupe que des privées tant qu'il y a de la place). nil si
// l'une n'est pas une adresse IP : un nom ne dit pas s'il est public.
func cleanAddrs(in []string) []string {
	var out []netip.Addr
	for _, s := range in {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil
		}
		if a = a.Unmap(); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(a, b netip.Addr) int {
		switch pa, pb := services.PublicIP(a), services.PublicIP(b); {
		case pa && !pb:
			return -1
		case pb && !pa:
			return 1
		}
		return 0
	})
	if len(out) > services.MaxAddrs {
		out = out[:services.MaxAddrs]
	}
	strs := make([]string, 0, len(out))
	for _, a := range out {
		strs = append(strs, a.String())
	}
	return strs
}

// serviceAddrs : les adresses par lesquelles un Service NodePort ou LoadBalancer se joint : tous
// les nœuds, ses externalIPs, et les adresses de son répartiteur. nil : inconnues.
func serviceAddrs(nodes nodeAddrs, external []string, ingress []lbIngress) []string {
	if !nodes.ok {
		return nil
	}
	addrs := slices.Concat(nodes.all, external)
	for _, in := range ingress {
		if in.IP == "" {
			return nil // répartiteur nommé (ELB…) : on ne sait pas
		}
		addrs = append(addrs, in.IP)
	}
	return cleanAddrs(addrs)
}

// lbIngress : une entrée de status.loadBalancer.ingress.
type lbIngress struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

// podPort : un port de conteneur, et son hostPort s'il en a un.
type podPort struct {
	ContainerPort int    `json:"containerPort"`
	HostPort      int    `json:"hostPort"`
	HostIP        string `json:"hostIP"`
	Protocol      string `json:"protocol"`
}

// svclbLabel : le label des pods de ServiceLB (k3s), qui relaient par hostPort les ports d'un
// LoadBalancer : l'exposition est celle des pods du Service, pas la leur.
const svclbLabel = "svccontroller.k3s.cattle.io/svcname"

// hostPorts : les ports qu'un pod ouvre sur son nœud (« 0.0.0.0:8080->80/tcp (hostPort) »), et les
// adresses du nœud par lesquelles ils se joignent (nil : inconnues).
func (p *pod) hostPorts(nodes nodeAddrs) (ports, addrs []string) {
	if _, ok := p.Metadata.Labels[svclbLabel]; ok {
		return nil, nil
	}
	for _, ct := range p.Spec.Containers {
		for _, hp := range ct.Ports {
			if hp.HostPort == 0 {
				continue
			}
			host := cmpOr(hp.HostIP, "0.0.0.0")
			proto := strings.ToLower(cmpOr(hp.Protocol, "tcp"))
			ports = append(ports, joinHost(host, hp.HostPort)+"->"+strconv.Itoa(hp.ContainerPort)+"/"+proto+" (hostPort)")
		}
	}
	if len(ports) == 0 {
		return nil, nil
	}
	if nodes.ok {
		addrs = nodes.byNode[p.Spec.NodeName]
	}
	return ports, addrs
}

func cmpOr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// joinHost : « hôte:port », l'IPv6 entre crochets.
func joinHost(host string, port int) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(port)
}
