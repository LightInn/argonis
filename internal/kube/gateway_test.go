package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

type obj = map[string]any

func ref(kv ...string) obj {
	o := obj{}
	for i := 0; i+1 < len(kv); i += 2 {
		o[kv[i]] = kv[i+1]
	}
	return o
}

// gatewayCluster : un cluster dont Traefik (NodePort sur des nœuds privés) sert la Gateway « web/pub ».
// paths ajoute ou remplace des réponses ; un entier est un code HTTP.
func gatewayCluster(t *testing.T, paths obj) *Client {
	t.Helper()
	svc := func(ns, name, kind string, sel obj) obj {
		return obj{"metadata": obj{"namespace": ns, "name": name}, "spec": obj{"type": kind, "selector": sel, "ports": []obj{{"port": 443, "nodePort": 30443, "targetPort": 8443}}}}
	}
	all := obj{
		"/api/v1/services": obj{"items": []obj{
			svc("traefik", "traefik", "NodePort", obj{"app.kubernetes.io/name": "traefik"}),
			svc("autre", "vpn", "NodePort", obj{"app": "vpn"}),
			svc("app", "front", "ClusterIP", obj{"app": "front"}), svc("app", "api", "ClusterIP", obj{"app": "api"}), svc("data", "pg", "ClusterIP", obj{"app": "pg"}),
		}},
		"/apis/gateway.networking.k8s.io":          obj{"versions": []obj{{"version": "v1"}, {"version": "v1alpha2"}, {"version": "v1beta1"}}},
		"/apis/gateway.networking.k8s.io/v1":       obj{"resources": []obj{{"name": "gateways"}, {"name": "httproutes"}, {"name": "httproutes/status"}}},
		"/apis/gateway.networking.k8s.io/v1beta1":  obj{"resources": []obj{{"name": "gateways"}, {"name": "referencegrants"}}},
		"/apis/gateway.networking.k8s.io/v1alpha2": obj{"resources": []obj{{"name": "tcproutes"}}},
		"/apis/gateway.networking.k8s.io/v1/gateways": obj{"items": []obj{{
			"metadata": obj{"namespace": "web", "name": "pub"},
			"spec": obj{"gatewayClassName": "traefik", "listeners": []obj{
				{"name": "https", "port": 443, "protocol": "HTTPS", "hostname": "*.example.com", "allowedRoutes": obj{"namespaces": ref("from", "All")}},
				{"name": "http", "port": 80, "protocol": "HTTP"}, // seulement les routes de son espace
				{"name": "pg", "port": 5432, "protocol": "TCP", "allowedRoutes": obj{"namespaces": ref("from", "All")}},
			}},
		}}},
		"/apis/gateway.networking.k8s.io/v1/httproutes": obj{"items": []obj{
			{"metadata": ref("namespace", "app", "name", "front"), "spec": obj{
				"parentRefs": []obj{ref("name", "pub", "namespace", "web")}, "hostnames": []string{"app.example.com", "app.autre.org"},
				"rules": []obj{{"backendRefs": []obj{ref("name", "front")}}, {"backendRefs": []obj{ref("name", "pg", "namespace", "data")}}},
			}},
			{"metadata": ref("namespace", "app", "name", "refusee"), "spec": obj{
				"parentRefs": []obj{ref("name", "pub", "namespace", "web")}, "rules": []obj{{"backendRefs": []obj{ref("name", "api")}}},
			}, "status": obj{"parents": []obj{{"parentRef": ref("name", "pub", "namespace", "web"), "conditions": []obj{ref("type", "Accepted", "status", "False")}}}}},
		}},
		"/apis/gateway.networking.k8s.io/v1alpha2/tcproutes":      obj{"items": []obj{}},
		"/apis/gateway.networking.k8s.io/v1beta1/referencegrants": obj{"items": []obj{}},
	}
	for k, v := range paths {
		all[k] = v
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch v := all[r.URL.Path].(type) {
		case nil:
			http.NotFound(w, r)
		case int:
			w.WriteHeader(v)
		default:
			_ = json.NewEncoder(w).Encode(v)
		}
	}))
	t.Cleanup(srv.Close)
	return &Client{base: srv.URL, http: srv.Client(), token: func() string { return "" }}
}

var privateNodes = nodeAddrs{ok: true, all: []string{"10.0.0.5"}}

// published : ports et adresses d'un pod de l'espace ns portant ces labels.
func published(c *Client, ns string, labels map[string]string) (ports, addrs []string) {
	return publication(c.services(context.Background(), privateNodes), privateNodes, &pod{Metadata: meta{Namespace: ns, Labels: labels}})
}

func TestGatewayRoutes(t *testing.T) {
	c := gatewayCluster(t, nil)
	ports, addrs := published(c, "app", map[string]string{"app": "front"})
	if !slices.Equal(ports, []string{"0.0.0.0:443->app.example.com (HTTPRoute front, Gateway pub)"}) || addrs != nil {
		t.Errorf("application : %v %v", ports, addrs)
	}
	if ports, _ := published(c, "app", map[string]string{"app": "api"}); len(ports) != 0 {
		t.Errorf("route refusée par le contrôleur : %v", ports)
	}
	if ports, _ := published(c, "data", map[string]string{"app": "pg"}); len(ports) != 0 {
		t.Errorf("autre espace sans ReferenceGrant : %v", ports)
	}
	// Le contrôleur : NodePort sur des nœuds privés, mais une route le traverse. Un autre NodePort
	// garde ses adresses privées.
	if ports, addrs := published(c, "traefik", map[string]string{"app.kubernetes.io/name": "traefik"}); len(ports) != 1 || addrs != nil {
		t.Errorf("contrôleur : %v %v", ports, addrs)
	}
	if _, addrs := published(c, "autre", map[string]string{"app": "vpn"}); !slices.Equal(addrs, []string{"10.0.0.5"}) {
		t.Errorf("autre NodePort : %v", addrs)
	}
	if w := c.Warnings(); len(w) != 0 {
		t.Errorf("avertissements : %v", w)
	}
}

func TestGatewayGrantAndTCP(t *testing.T) {
	c := gatewayCluster(t, obj{
		"/apis/gateway.networking.k8s.io/v1beta1/referencegrants": obj{"items": []obj{{
			"metadata": ref("namespace", "data", "name", "pg"), "spec": obj{"from": []obj{ref("kind", "HTTPRoute", "namespace", "app")}, "to": []obj{ref("kind", "Service", "name", "pg")}},
		}}},
		"/apis/gateway.networking.k8s.io/v1alpha2/tcproutes": obj{"items": []obj{{
			"metadata": ref("namespace", "app", "name", "brut"), "spec": obj{"parentRefs": []obj{ref("name", "pub", "namespace", "web", "sectionName", "pg")}, "rules": []obj{{"backendRefs": []obj{ref("name", "api")}}}},
		}}},
	})
	if ports, _ := published(c, "data", map[string]string{"app": "pg"}); len(ports) != 1 {
		t.Errorf("ReferenceGrant : %v", ports)
	}
	if ports, _ := published(c, "app", map[string]string{"app": "api"}); !slices.Equal(ports, []string{"0.0.0.0:5432->* (TCPRoute brut, Gateway pub)"}) {
		t.Errorf("TCPRoute : %v", ports)
	}
}

func TestGatewayAnnotation(t *testing.T) {
	gw := func(v string) obj {
		return obj{"items": []obj{{"metadata": obj{"namespace": "web", "name": "pub", "annotations": ref(ExposureAnnotation, v)}, "spec": obj{"gatewayClassName": "traefik", "listeners": []obj{
			{"name": "https", "port": 443, "protocol": "HTTPS", "allowedRoutes": obj{"namespaces": ref("from", "All")}},
		}}}}}
	}
	const gws, routes = "/apis/gateway.networking.k8s.io/v1/gateways", "/apis/gateway.networking.k8s.io/v1/httproutes"
	traefik := map[string]string{"app.kubernetes.io/name": "traefik"}
	c := gatewayCluster(t, obj{gws: gw("interne")})
	if ports, _ := published(c, "app", map[string]string{"app": "front"}); len(ports) != 0 {
		t.Errorf("interne : %v", ports)
	}
	if _, addrs := published(c, "traefik", traefik); len(addrs) != 1 {
		t.Errorf("interne, contrôleur : %v", addrs)
	}
	c = gatewayCluster(t, obj{gws: gw("internet"), routes: obj{"items": []obj{}}})
	if _, addrs := published(c, "traefik", traefik); addrs != nil {
		t.Errorf("internet sans route, contrôleur : %v", addrs)
	}
}

// Sans les CRD, rien n'est dit ; sans le droit, l'analyse le dit.
func TestGatewayAbsentOrDenied(t *testing.T) {
	c := gatewayCluster(t, obj{"/apis/gateway.networking.k8s.io": http.StatusNotFound})
	if ports, _ := published(c, "app", map[string]string{"app": "front"}); len(ports) != 0 || len(c.Warnings()) != 0 {
		t.Errorf("sans CRD : %v %v", ports, c.Warnings())
	}
	c = gatewayCluster(t, obj{"/apis/gateway.networking.k8s.io/v1/httproutes": http.StatusForbidden})
	published(c, "app", nil)
	if w := c.Warnings(); len(w) != 1 || !strings.Contains(w[0], "httproutes") || !strings.Contains(w[0], "ClusterRole") {
		t.Errorf("droit refusé : %v", w)
	}
}

func TestTraefikIngressRoute(t *testing.T) {
	c := gatewayCluster(t, obj{
		"/apis/gateway.networking.k8s.io": http.StatusNotFound,
		"/apis/traefik.io":                obj{"versions": []obj{ref("version", "v1alpha1")}},
		"/apis/traefik.io/v1alpha1":       obj{"resources": []obj{ref("name", "ingressroutes")}},
		"/apis/traefik.io/v1alpha1/ingressroutes": obj{"items": []obj{{"metadata": ref("namespace", "app", "name", "front"), "spec": obj{"tls": obj{}, "routes": []obj{
			{"match": "Host(`a.example.com`) || Host(`b.example.com`) && PathPrefix(`/x`)", "services": []obj{ref("name", "front")}},
		}}}}},
	})
	ports, _ := published(c, "app", map[string]string{"app": "front"})
	if !slices.Equal(ports, []string{"0.0.0.0:443->a.example.com (IngressRoute front)", "0.0.0.0:443->b.example.com (IngressRoute front)"}) {
		t.Errorf("%v", ports)
	}
}
