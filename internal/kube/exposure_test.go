package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

// publishMux : un cluster de deux nœuds (nodes : leur JSON, nil : liste refusée) qui publie une
// base MongoDB par un Service (svc : son type et son statut), un relais par hostPort et un pod
// de ServiceLB (k3s).
func publishMux(nodes []map[string]any, svc map[string]any) *http.ServeMux {
	running := map[string]any{"running": map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{
				"metadata": map[string]any{"name": "mongo-0", "namespace": "data", "labels": map[string]string{"app": "mongo"}, "ownerReferences": []map[string]string{{"kind": "StatefulSet", "name": "mongo"}}},
				"spec":     map[string]any{"nodeName": "k3s-a", "containers": []map[string]any{{"name": "mongo", "image": "mongo:7"}}},
				"status":   map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "mongo", "imageID": "mongo@sha256:aaa", "state": running}}},
			},
			{
				"metadata": map[string]any{"name": "relay-x", "namespace": "edge", "ownerReferences": []map[string]string{{"kind": "DaemonSet", "name": "relay"}}},
				"spec": map[string]any{"nodeName": "k3s-b", "containers": []map[string]any{{
					"name": "relay", "image": "relay:1", "ports": []map[string]any{{"containerPort": 80, "hostPort": 8080, "protocol": "TCP"}, {"containerPort": 9000}},
				}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "relay", "imageID": "relay@sha256:bbb", "state": running}}},
			},
			{
				"metadata": map[string]any{"name": "svclb-mongo-x", "namespace": "kube-system", "labels": map[string]string{svclbLabel: "mongo"}, "ownerReferences": []map[string]string{{"kind": "DaemonSet", "name": "svclb-mongo"}}},
				"spec": map[string]any{"nodeName": "k3s-a", "containers": []map[string]any{{
					"name": "lb", "image": "klipper-lb:1", "ports": []map[string]any{{"containerPort": 27017, "hostPort": 27017}},
				}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{{"name": "lb", "imageID": "klipper@sha256:ccc", "state": running}}},
			},
		}})
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, _ *http.Request) {
		s := map[string]any{"metadata": map[string]any{"namespace": "data", "name": "mongo"}, "spec": map[string]any{
			"type": "NodePort", "selector": map[string]string{"app": "mongo"},
			"ports": []map[string]any{{"port": 27017, "nodePort": 30017, "targetPort": 27017, "protocol": "TCP"}},
		}}
		for k, v := range svc {
			if k == "status" {
				s["status"] = v
				continue
			}
			s["spec"].(map[string]any)[k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{s}})
	})
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
		if nodes == nil {
			http.Error(w, "interdit", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": nodes})
	})
	return mux
}

func node(name, provider string, addrs ...[2]string) map[string]any {
	var as []map[string]string
	for _, a := range addrs {
		as = append(as, map[string]string{"type": a[0], "address": a[1]})
	}
	return map[string]any{"metadata": map[string]any{"name": name}, "spec": map[string]any{"providerID": provider}, "status": map[string]any{"addresses": as}}
}

// Issue 36 : avec ses ports publiés, un pod dit par quelles adresses ils se joignent ; inconnues
// dès qu'un doute subsiste.
func TestPublicationAddresses(t *testing.T) {
	private := []map[string]any{
		node("k3s-a", "k3s://k3s-a", [2]string{"InternalIP", "10.10.0.11"}, [2]string{"InternalIP", "fd42:abcd::11"}, [2]string{"Hostname", "k3s-a"}),
		node("k3s-b", "k3s://k3s-b", [2]string{"InternalIP", "10.10.0.12"}),
	}
	pick := func(t *testing.T, nodes []map[string]any, svc map[string]any) map[string][2][]string {
		t.Helper()
		c := kubeTest(t, publishMux(nodes, svc))
		cs, err := c.Containers(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][2][]string{}
		for _, ct := range cs {
			out[ct.Name] = [2][]string{ct.PublicPorts, ct.Addresses}
		}
		return out
	}
	got := pick(t, private, nil)
	if m := got["data/mongo"]; !slices.Equal(m[0], []string{"0.0.0.0:30017->27017/tcp"}) || !slices.Equal(m[1], []string{"10.10.0.11", "fd42:abcd::11", "10.10.0.12"}) {
		t.Errorf("NodePort : %v", m)
	}
	if r := got["edge/relay"]; !slices.Equal(r[0], []string{"0.0.0.0:8080->80/tcp (hostPort)"}) || !slices.Equal(r[1], []string{"10.10.0.12"}) {
		t.Errorf("hostPort : %v", r)
	}
	if lb := got["kube-system/svclb-mongo"]; len(lb[0]) != 0 || lb[1] != nil {
		t.Errorf("ServiceLB : %v", lb)
	}

	// Une adresse publique (ExternalIP) passe en tête ; un répartiteur ajoute la sienne.
	public := []map[string]any{node("k3s-a", "", [2]string{"InternalIP", "10.10.0.11"}, [2]string{"ExternalIP", "203.0.113.9"}), private[1]}
	got = pick(t, public, map[string]any{"type": "LoadBalancer", "status": map[string]any{"loadBalancer": map[string]any{"ingress": []map[string]string{{"ip": "192.168.5.40"}}}}})
	if m := got["data/mongo"][1]; !slices.Equal(m, []string{"203.0.113.9", "10.10.0.11", "10.10.0.12", "192.168.5.40"}) {
		t.Errorf("LoadBalancer : %v", m)
	}

	for name, c := range map[string]struct {
		nodes []map[string]any
		svc   map[string]any
	}{
		"nœuds illisibles":     {nil, nil},
		"nœud de cloud":        {[]map[string]any{node("k3s-a", "aws:///eu-west-3a/i-0abc", [2]string{"InternalIP", "172.31.5.10"})}, nil},
		"nœud nommé":           {[]map[string]any{node("k3s-a", "", [2]string{"InternalIP", "10.10.0.11"}, [2]string{"ExternalDNS", "a.example.org"})}, nil},
		"répartiteur nommé":    {private, map[string]any{"type": "LoadBalancer", "status": map[string]any{"loadBalancer": map[string]any{"ingress": []map[string]string{{"hostname": "lb.example.org"}}}}}},
		"externalIP illisible": {private, map[string]any{"externalIPs": []string{"pas-une-ip"}}},
	} {
		if m := pick(t, c.nodes, c.svc)["data/mongo"]; len(m[0]) != 1 || m[1] != nil {
			t.Errorf("%s : %v", name, m)
		}
	}
}
