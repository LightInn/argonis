package kube

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Ce que publient la Gateway API (Gateway et ses HTTPRoute, GRPCRoute, TLSRoute, TCPRoute) et les
// IngressRoute de Traefik (issue 48). Comme une Ingress, une route rend joignable un Service qui ne
// l'est pas lui-même : sans elle, une application ouverte à tous serait classée comme interne.
//
// Le contrôleur qui sert ces routes est la porte d'entrée : ses Services sont dits ouverts même si
// les nœuds n'ont que des adresses privées, car un répartiteur ou une redirection, invisible du
// cluster, est devant lui. L'annotation ExposureAnnotation d'une Gateway tranche.

const (
	gatewayGroup = "gateway.networking.k8s.io"
	traefikGroup = "traefik.io"

	// ExposureAnnotation se pose sur une Gateway : « interne », ses routes n'ouvrent rien sur Internet ;
	// « internet », son contrôleur est joignable d'Internet même sans route.
	ExposureAnnotation = "argonis.io/exposition"
	exposureInternal   = "interne"
	exposureInternet   = "internet"

	// gatewayNameLabel : posé par les contrôleurs qui créent un Service par Gateway.
	gatewayNameLabel = "gateway.networking.k8s.io/gateway-name"
)

// apiGroup : les ressources d'un groupe d'API que le cluster connaît, avec leur version.
type apiGroup struct {
	c        *Client
	name     string
	versions map[string]string // ressource → version
	denied   []string          // ressources présentes mais illisibles
}

// apiGroup lit ce que le cluster sait d'un groupe ; ok faux : il ne l'a pas (CRD absentes).
func (c *Client) apiGroup(ctx context.Context, group string) (*apiGroup, bool) {
	var g struct {
		Versions []struct {
			Version string `json:"version"`
		} `json:"versions"`
	}
	if err := c.getJSON(ctx, "/apis/"+group, nil, &g); err != nil {
		return nil, false
	}
	out := &apiGroup{c: c, name: group, versions: map[string]string{}}
	for _, v := range g.Versions { // la préférée du serveur d'abord
		var l struct {
			Resources []struct {
				Name string `json:"name"`
			} `json:"resources"`
		}
		if err := c.getJSON(ctx, "/apis/"+group+"/"+v.Version, nil, &l); err != nil {
			continue
		}
		for _, r := range l.Resources {
			if out.versions[r.Name] == "" {
				out.versions[r.Name] = v.Version
			}
		}
	}
	return out, len(out.versions) > 0
}

// list lit tous les objets d'une ressource ; faux si elle n'existe pas ou ne se lit pas.
func list[T any](ctx context.Context, g *apiGroup, resource string) ([]T, bool) {
	v := g.versions[resource]
	if v == "" {
		return nil, false
	}
	var out []T
	q := url.Values{"limit": {"500"}}
	for range 100 {
		var l struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []T `json:"items"`
		}
		if err := g.c.getJSON(ctx, "/apis/"+g.name+"/"+v+"/"+resource, q, &l); err != nil {
			var st *statusError
			if errors.As(err, &st) && (st.code == http.StatusForbidden || st.code == http.StatusUnauthorized) {
				g.denied = append(g.denied, resource)
			}
			return out, false
		}
		out = append(out, l.Items...)
		if l.Metadata.Continue == "" {
			break
		}
		q.Set("continue", l.Metadata.Continue)
	}
	return out, true
}

// warnDenied dit les ressources que le compte n'a pas le droit de lire : sans elles, une application
// publique passerait pour interne.
func (g *apiGroup) warnDenied() {
	if len(g.denied) > 0 {
		g.c.warn("exposition incomplète : Argonis n'a pas le droit de lister " + strings.Join(g.denied, ", ") + " (" + g.name +
			"), des applications publiées par elles peuvent être dites non exposées. Mettre à jour le chart, ou ajouter ce droit au ClusterRole d'Argonis")
	}
}

type gateway struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Class     string     `json:"gatewayClassName"`
		Listeners []listener `json:"listeners"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Value string `json:"value"`
		} `json:"addresses"`
	} `json:"status"`

	open bool // une route y est attachée, ou elle est déclarée publique
}

type listener struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Allowed  struct {
		Namespaces struct {
			From string `json:"from"`
		} `json:"namespaces"`
	} `json:"allowedRoutes"`
}

type objectRef struct {
	Group     *string `json:"group"`
	Kind      string  `json:"kind"`
	Namespace string  `json:"namespace"`
	Name      string  `json:"name"`
	Section   string  `json:"sectionName"`
	Port      int     `json:"port"`
}

type gatewayRoute struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Parents   []objectRef `json:"parentRefs"`
		Hostnames []string    `json:"hostnames"`
		Rules     []struct {
			Backends []objectRef `json:"backendRefs"`
		} `json:"rules"`
	} `json:"spec"`
	Status struct {
		Parents []struct {
			Parent     objectRef `json:"parentRef"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"parents"`
	} `json:"status"`
}

// accepted : ce que le contrôleur dit de la route sur cette Gateway ; known faux : rien encore.
func (r *gatewayRoute) accepted(p objectRef) (ok, known bool) {
	for _, st := range r.Status.Parents {
		if st.Parent.Name != p.Name || cmp.Or(st.Parent.Namespace, r.Metadata.Namespace) != cmp.Or(p.Namespace, r.Metadata.Namespace) || st.Parent.Section != p.Section || st.Parent.Port != p.Port {
			continue
		}
		for _, c := range st.Conditions {
			if c.Type == "Accepted" {
				ok, known = ok || c.Status == "True", true
			}
		}
	}
	return ok, known
}

type referenceGrant struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		From []objectRef `json:"from"`
		To   []objectRef `json:"to"`
	} `json:"spec"`
}

// routeKinds : les routes lues, et les protocoles d'écoute auxquels chacune s'attache.
var routeKinds = []struct {
	resource, kind string
	protocols      []string
}{
	{"httproutes", "HTTPRoute", []string{"HTTP", "HTTPS"}},
	{"grpcroutes", "GRPCRoute", []string{"HTTP", "HTTPS"}},
	{"tlsroutes", "TLSRoute", []string{"TLS"}},
	{"tcproutes", "TCPRoute", []string{"TCP", "TLS"}},
}

// gatewayScan : ce qu'il faut pour relier une route à ses pods.
type gatewayScan struct {
	selectors map[string]map[string]string // « espace/nom » d'un Service → sélecteur
	gateways  map[string]*gateway          // « espace/nom »
	grants    []referenceGrant
	granted   bool // les autorisations sont lues : sans elles, un renvoi entre espaces est cru
	out       []exposedService
}

// gateways rend les services que publient les routes de la Gateway API, et les Gateways ouvertes.
func (c *Client) gateways(ctx context.Context, selectors map[string]map[string]string) ([]exposedService, []*gateway) {
	g, ok := c.apiGroup(ctx, gatewayGroup)
	if !ok {
		return nil, nil
	}
	defer g.warnDenied()
	sc := gatewayScan{selectors: selectors, gateways: map[string]*gateway{}}
	gws, _ := list[gateway](ctx, g, "gateways")
	for i := range gws {
		gw := &gws[i]
		gw.open = gw.Metadata.Annotations[ExposureAnnotation] == exposureInternet
		sc.gateways[gw.Metadata.Namespace+"/"+gw.Metadata.Name] = gw
	}
	sc.grants, sc.granted = list[referenceGrant](ctx, g, "referencegrants")
	for _, k := range routeKinds {
		routes, _ := list[gatewayRoute](ctx, g, k.resource)
		for i := range routes {
			for _, p := range routes[i].Spec.Parents {
				sc.route(k.kind, k.protocols, &routes[i], p)
			}
		}
	}
	var open []*gateway
	for i := range gws {
		if gws[i].open {
			open = append(open, &gws[i])
		}
	}
	return sc.out, open
}

// route ajoute ce qu'une route publie par l'une de ses Gateways.
func (sc *gatewayScan) route(kind string, protocols []string, r *gatewayRoute, p objectRef) {
	if cmp.Or(p.Kind, "Gateway") != "Gateway" {
		return // un Service : du maillage interne, rien d'ouvert
	}
	gw := sc.gateways[cmp.Or(p.Namespace, r.Metadata.Namespace)+"/"+p.Name]
	if gw == nil || gw.Metadata.Annotations[ExposureAnnotation] == exposureInternal {
		return
	}
	ok, known := r.accepted(p)
	if known && !ok {
		return
	}
	var ports []string
	for _, l := range gw.Spec.Listeners {
		if !l.serves(protocols, p) || !known && !l.admits(gw, r) {
			continue
		}
		for _, host := range l.hosts(r.Spec.Hostnames) {
			ports = append(ports, "0.0.0.0:"+strconv.Itoa(l.Port)+"->"+host+" ("+kind+" "+r.Metadata.Name+", Gateway "+gw.Metadata.Name+")")
		}
	}
	if len(ports) > 0 && sc.publish(kind, r, ports) {
		gw.open = true
	}
}

// publish rend joignables par ports les Services où mène la route ; faux : aucun.
func (sc *gatewayScan) publish(kind string, r *gatewayRoute, ports []string) bool {
	n := len(sc.out)
	for _, rule := range r.Spec.Rules {
		for _, b := range rule.Backends {
			ns, sel := b.service(r.Metadata.Namespace, sc.selectors)
			if sel != nil && sc.allowed(kind, r.Metadata.Namespace, ns, b.Name) {
				sc.out = append(sc.out, exposedService{ns, sel, ports, nil})
			}
		}
	}
	return len(sc.out) > n
}

const kindService = "Service"

// service : l'espace et le sélecteur du Service désigné depuis l'espace from (nil : pas un Service
// connu).
func (o *objectRef) service(from string, selectors map[string]map[string]string) (string, map[string]string) {
	ns := cmp.Or(o.Namespace, from)
	if cmp.Or(o.Kind, kindService) != kindService {
		return ns, nil
	}
	return ns, selectors[ns+"/"+o.Name]
}

// serves : la route peut s'attacher à cette écoute (protocole, nom et port demandés).
func (l *listener) serves(protocols []string, p objectRef) bool {
	return slices.Contains(protocols, l.Protocol) && (p.Section == "" || p.Section == l.Name) && (p.Port == 0 || p.Port == l.Port)
}

// admits : l'écoute accepte les routes de cet espace de noms, quand le contrôleur n'a rien dit. Un
// choix par labels d'espace ne se vérifie pas ici : cru, une route de trop vaut mieux qu'une tue.
func (l *listener) admits(gw *gateway, r *gatewayRoute) bool {
	return l.Allowed.Namespaces.From != "" && l.Allowed.Namespaces.From != "Same" || gw.Metadata.Namespace == r.Metadata.Namespace
}

// hosts : les noms publiés par une route sur cette écoute (« * » : tous).
func (l *listener) hosts(names []string) []string {
	if len(names) == 0 {
		return []string{cmp.Or(l.Hostname, "*")}
	}
	var out []string
	for _, n := range names {
		switch {
		case l.Hostname == "" || hostCovers(l.Hostname, n):
			out = append(out, n)
		case hostCovers(n, l.Hostname):
			out = append(out, l.Hostname)
		}
	}
	return out
}

// hostCovers : le nom pattern (« *.example.com » compris) couvre host.
func hostCovers(pattern, host string) bool {
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok {
		return strings.HasSuffix(host, suffix)
	}
	return pattern == host
}

// allowed : le renvoi d'une route vers un Service d'un autre espace demande une ReferenceGrant de là-bas.
func (sc *gatewayScan) allowed(kind, from, to, service string) bool {
	if from == to || !sc.granted {
		return true
	}
	return slices.ContainsFunc(sc.grants, func(g referenceGrant) bool {
		return g.Metadata.Namespace == to &&
			slices.ContainsFunc(g.Spec.From, func(r objectRef) bool { return r.Kind == kind && r.Namespace == from }) &&
			slices.ContainsFunc(g.Spec.To, func(r objectRef) bool { return r.Kind == kindService && (r.Name == "" || r.Name == service) })
	})
}

// frontService : un Service LoadBalancer ou NodePort, porte d'entrée possible d'une Gateway.
type frontService struct {
	at       int // sa place parmi les services exposés
	meta     meta
	selector map[string]string
	addrs    []string // adresses de son répartiteur
}

// serves : ce Service est celui du contrôleur de la Gateway : créé pour elle, à la même adresse, ou
// dont les pods portent le nom de sa classe (Traefik, un seul Service pour toutes).
func (f *frontService) serves(gw *gateway) bool {
	if f.meta.Labels[gatewayNameLabel] == gw.Metadata.Name && f.meta.Namespace == gw.Metadata.Namespace {
		return true
	}
	for _, a := range gw.Status.Addresses {
		if a.Value != "" && slices.Contains(f.addrs, a.Value) {
			return true
		}
	}
	class := gw.Spec.Class
	return class != "" && (f.selector["app.kubernetes.io/name"] == class || f.selector["app"] == class)
}

// openFronts rend inconnues les adresses des Services qui servent une Gateway ouverte : des nœuds
// aux adresses privées ne disent plus qu'ils sont hors d'atteinte.
func openFronts(out []exposedService, fronts []frontService, open []*gateway) {
	for i := range fronts {
		if slices.ContainsFunc(open, fronts[i].serves) {
			out[fronts[i].at].addrs = nil
		}
	}
}

type ingressRoute struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		TLS    *struct{} `json:"tls"`
		Routes []struct {
			Match    string      `json:"match"`
			Services []objectRef `json:"services"`
		} `json:"routes"`
	} `json:"spec"`
}

var (
	routeHost     = regexp.MustCompile(`Host(?:SNI)?\(([^)]*)\)`)
	routeHostName = regexp.MustCompile("[`\"']([^`\"']+)[`\"']")
)

// matchHosts : les noms que cite la règle d'une IngressRoute (« Host(`a.example.com`) && … ») ;
// « * » si elle n'en cite aucun.
func matchHosts(rule string) []string {
	var out []string
	for _, m := range routeHost.FindAllStringSubmatch(rule, -1) {
		for _, h := range routeHostName.FindAllStringSubmatch(m[1], -1) {
			out = append(out, h[1])
		}
	}
	if len(out) == 0 {
		return []string{"*"}
	}
	return out
}

// ingressRoutes rend les services que publient les IngressRoute de Traefik.
func (c *Client) ingressRoutes(ctx context.Context, selectors map[string]map[string]string) []exposedService {
	g, ok := c.apiGroup(ctx, traefikGroup)
	if !ok {
		return nil
	}
	defer g.warnDenied()
	routes, _ := list[ingressRoute](ctx, g, "ingressroutes")
	var out []exposedService
	for i := range routes {
		r := &routes[i]
		port := "80"
		if r.Spec.TLS != nil {
			port = "443"
		}
		for _, x := range r.Spec.Routes {
			var ports []string
			for _, h := range matchHosts(x.Match) {
				ports = append(ports, "0.0.0.0:"+port+"->"+h+" (IngressRoute "+r.Metadata.Name+")")
			}
			out = append(out, publishAll(x.Services, r.Metadata.Namespace, selectors, ports)...)
		}
	}
	return out
}

func publishAll(refs []objectRef, from string, selectors map[string]map[string]string, ports []string) []exposedService {
	var out []exposedService
	for i := range refs {
		if ns, sel := refs[i].service(from, selectors); sel != nil {
			out = append(out, exposedService{ns, sel, ports, nil})
		}
	}
	return out
}
