package incus

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

func TestClientOverUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "u.sock")
	l, err := new(net.ListenConfig).Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/1.0/instances", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("all-projects") != "true" {
			t.Errorf("tous les projets attendus : %q", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"metadata":[{"name":"vm1","project":"lab","type":"virtual-machine","status":"Running","architecture":"aarch64",
			"expanded_devices":{"eth0":{"type":"nic"},"root":{"type":"disk","path":"/","pool":"ssd"}},
			"state":{"network":{"lo":{"addresses":[{"family":"inet","address":"127.0.0.1","scope":"local"}]},
			"enp5s0":{"addresses":[{"family":"inet6","address":"fe80::1","scope":"link"},{"family":"inet","address":"10.1.2.3","scope":"global"}]}}}}]}`))
	})
	mux.HandleFunc("/1.0/instances/vm1/files", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("project") != "lab" {
			t.Errorf("projet de l'instance : %q", r.URL.Query().Get("project"))
		}
		if r.URL.Query().Get("path") == "/etc/os-release" {
			_, _ = w.Write([]byte("ID=debian\n"))
			return
		}
		http.NotFound(w, r)
	})
	go func() { _ = http.Serve(l, mux) }()
	defer func() { _ = l.Close() }()
	c, err := New(sock, "")
	if err != nil {
		t.Fatal(err)
	}
	ins, err := c.Instances(context.Background())
	if err != nil || len(ins) != 1 || !ins[0].Running() || ins[0].Project != "lab" || len(ins[0].Addresses) != 1 || ins[0].Addresses[0] != "10.1.2.3" || ins[0].Pool != "ssd" {
		t.Fatalf("%+v %v", ins, err)
	}
	b, err := c.ReadFile(context.Background(), ins[0], "/etc/os-release")
	if err != nil || string(b) != "ID=debian\n" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := c.ReadFile(context.Background(), ins[0], "/nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("attendu ErrNotFound : %v", err)
	}
}

func TestParseKubeconfig(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	kc, err := ParseKubeconfig([]byte("clusters:\n- cluster: {certificate-authority-data: " + b64("CA") + "}\nusers:\n- user: {client-certificate-data: " + b64("C") + ", client-key-data: " + b64("K") + "}\n"))
	if err != nil || string(kc.CA) != "CA" || string(kc.Cert) != "C" || string(kc.Key) != "K" {
		t.Fatalf("%+v %v", kc, err)
	}
	if _, err := ParseKubeconfig([]byte("clusters: []")); err == nil {
		t.Fatal("kubeconfig vide accepté")
	}
}

// Une VM k3s a plusieurs interfaces : l'adresse à joindre est celle de la carte réseau de
// la VM, jamais la passerelle cni0 (10.42.0.1) ni les interfaces de pods.
func TestPickAddresses(t *testing.T) {
	ifaces := map[string][]string{
		"lo":        {"127.0.0.1"},
		"cni0":      {"10.42.0.1"},
		"flannel.1": {"10.42.0.0"},
		"docker0":   {"172.17.0.1"},
		"veth1a2b":  {"10.9.9.9"},
		"enp5s0":    {"10.233.158.5"},
	}
	for i := range 50 { // l'ordre d'une map Go est aléatoire : le résultat ne doit pas l'être
		got := pickAddresses(ifaces)
		if len(got) != 1 || got[0] != "10.233.158.5" {
			t.Fatalf("tour %d : %v", i, got)
		}
	}
	two := pickAddresses(map[string][]string{"enp6s0": {"10.0.0.2"}, "enp5s0": {"10.0.0.1"}})
	if len(two) != 2 || two[0] != "10.0.0.1" {
		t.Fatalf("ordre déterministe par nom d'interface : %v", two)
	}
	only := pickAddresses(map[string][]string{"cni0": {"10.42.0.1"}})
	if len(only) != 1 || only[0] != "10.42.0.1" {
		t.Fatalf("sans autre choix, on garde ce qu'on a : %v", only)
	}
}

func TestRootfs(t *testing.T) {
	for _, c := range []struct {
		in   Instance
		want string
	}{
		{Instance{Name: "web", Type: "container", Pool: "default"}, "/s/default/containers/web/rootfs"},
		{Instance{Name: "web", Project: "default", Type: "container", Pool: "ssd"}, "/s/ssd/containers/web/rootfs"},
		{Instance{Name: "web", Project: "lab", Type: "container", Pool: "ssd"}, "/s/ssd/containers/lab_web/rootfs"},
		{Instance{Name: "vm", Type: "virtual-machine", Pool: "ssd"}, ""},
		{Instance{Name: "web", Type: "container"}, ""},
		{Instance{Name: "web", Type: "container", Pool: "../etc"}, ""},
	} {
		got, ok := c.in.Rootfs("/s")
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%+v : %q %v, attendu %q", c.in, got, ok, c.want)
		}
	}
}
