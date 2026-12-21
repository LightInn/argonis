package kube

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

// fakeK3s : l'API d'un cluster de deux nœuds. Elle applique le filtre spec.nodeName comme
// la vraie : sans lui, les pods de l'autre nœud reviendraient aussi.
func fakeK3s(t *testing.T, image, imageID string) *httptest.Server {
	t.Helper()
	pod := func(nm, node, img, id string) map[string]any {
		return map[string]any{
			"metadata": map[string]any{
				"name": nm, "namespace": "prod", "labels": map[string]string{"app": "web", "app.kubernetes.io/part-of": "boutique"},
				"ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f8c6b5d"}},
			},
			"spec": map[string]any{"nodeName": node, "containers": []map[string]string{{"name": "web", "image": img}}},
			"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{
				{"name": "web", "imageID": id, "state": map[string]any{"running": map[string]any{}}},
			}},
		}
	}
	pods := []map[string]any{
		pod("web-7d9f8c6b5d-aaaaa", "noeud-1", image, imageID),
		// Registre injoignable (port 1) : aucun accès réseau réel dans les tests.
		pod("web-7d9f8c6b5d-bbbbb", "noeud-2", "127.0.0.1:1/autre/app:2", "127.0.0.1:1/autre/app@sha256:"+strings.Repeat("b", 64)),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var items []map[string]any
		node, _ := strings.CutPrefix(r.URL.Query().Get("fieldSelector"), "spec.nodeName=")
		for _, p := range pods {
			if node == "" || p["spec"].(map[string]any)["nodeName"] == node {
				items = append(items, p)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	})
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"namespace": "prod", "name": "web"}, "spec": map[string]any{
				"type": "ClusterIP", "selector": map[string]string{"app": "web"},
				"ports": []map[string]any{{"port": 80, "targetPort": 8080}},
			}},
		}})
	})
	mux.HandleFunc("/apis/networking.k8s.io/v1/ingresses", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"metadata": map[string]any{"namespace": "prod", "name": "web"}, "spec": map[string]any{
				"tls": []map[string]any{{"hosts": []string{"app.example.com"}}},
				"rules": []map[string]any{{"host": "app.example.com", "http": map[string]any{"paths": []map[string]any{
					{"path": "/", "backend": map[string]any{"service": map[string]any{"name": "web"}}},
				}}}},
			}},
		}})
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writeFile(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, mode); err != nil {
		t.Fatal(err)
	}
}

func certPEM(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// kubeletCert : un certificat client de kubelet, dont le CN nomme le nœud.
func kubeletCert(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"system:nodes"}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeCtr pose un faux `k3s` sous root : il note ses arguments et recopie srcTar dans
// l'archive demandée, ou échoue si fail.
func fakeCtr(t *testing.T, root, srcTar string, fail bool) (argsFile string) {
	t.Helper()
	return fakeCtrAt(t, filepath.Join(root, "usr/local/bin/k3s"), srcTar, fail)
}

// fakeCtrAt pose le faux binaire au chemin donné.
func fakeCtrAt(t *testing.T, bin, srcTar string, fail bool) (argsFile string) {
	t.Helper()
	argsFile = filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\necho \"$@\" > '" + argsFile + "'\n"
	if fail {
		script += "echo 'ctr: image \"x\": not found' >&2\nexit 1\n"
	} else {
		script += "for a; do out=$prev; prev=$a; done\ncp '" + srcTar + "' \"$out\"\n"
	}
	writeFile(t, bin, []byte(script), 0o700)
	return argsFile
}

func randomTar(t *testing.T) string {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "src.tar")
	if err := tarball.WriteToFile(p, name.MustParseReference("docker.io/library/nginx:1.27"), img); err != nil {
		t.Fatal(err)
	}
	return p
}

// Nœud serveur : kubeconfig de l'administrateur, nom du nœud tiré du certificat du kubelet,
// pods de ce nœud seulement, exposition par Ingress, image exportée du containerd local.
func TestLocalK3sServerNode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script shell")
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	srv := fakeK3s(t, "nginx:1.27", "docker.io/library/nginx@"+digest)
	root := t.TempDir()
	kubeconfig := "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(certPEM(srv)) +
		"\n    server: " + srv.URL + "\n  name: default\nusers:\n- name: default\n  user:\n    token: tok\n"
	writeFile(t, filepath.Join(root, "etc/rancher/k3s/k3s.yaml"), []byte(kubeconfig), 0o600)
	writeFile(t, filepath.Join(root, "var/lib/rancher/k3s/agent/client-kubelet.crt"), kubeletCert(t, "system:node:noeud-1"), 0o600)
	argsFile := fakeCtr(t, root, randomTar(t), false)

	d, ok := DetectLocal(root)
	if !ok || d.Name != "k3s" {
		t.Fatalf("k3s non détecté : %+v", d)
	}
	if _, ok := DetectLocal(t.TempDir()); ok {
		t.Fatal("détecté sans kubeconfig")
	}
	c, err := OpenLocal(root, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.NodeName != "noeud-1" || c.Local == nil {
		t.Fatalf("nœud %q, export local %v", c.NodeName, c.Local)
	}
	ctx := context.Background()
	cs, err := c.Containers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("seuls les pods de noeud-1 attendus : %+v", cs)
	}
	got := cs[0]
	if got.Name != "prod/web" || got.ImageID != digest || got.Labels[WorkloadLabel] != "Deployment/web" ||
		got.Labels["app.kubernetes.io/part-of"] != "boutique" || got.Labels["io.kubernetes.pod.namespace"] != "prod" {
		t.Fatalf("conteneur : %+v", got)
	}
	if len(got.PublicPorts) != 1 || got.PublicPorts[0] != "0.0.0.0:443->app.example.com (Ingress web)" {
		t.Fatalf("exposition par l'Ingress attendue : %v", got.PublicPorts)
	}
	if want := caIdentity(certPEM(srv)); want == "" || got.Labels[ClusterLabel] != want {
		t.Fatalf("cluster tiré de l'autorité du kubeconfig : %q, attendu %q", got.Labels[ClusterLabel], want)
	}
	c.Cluster = "prod-eu" // ARGONIS_CLUSTER_NAME
	if cs, err := c.Containers(ctx); err != nil || cs[0].Labels[ClusterLabel] != "prod-eu" {
		t.Fatalf("cluster réglé : %+v %v", cs, err)
	}

	dir := t.TempDir()
	tar, err := c.SaveImage(ctx, digest, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tarball.ImageFromPath(tar, nil); err != nil {
		t.Fatalf("archive exportée illisible : %v", err)
	}
	args, _ := os.ReadFile(argsFile)
	want := "ctr --address " + filepath.Join(root, "run/k3s/containerd/containerd.sock") + " --namespace k8s.io images export --platform linux/" +
		runtime.GOARCH + " -- " + tar + " docker.io/library/nginx@" + digest
	if strings.TrimSpace(string(args)) != want {
		t.Fatalf("ctr appelé avec\n%s\nattendu\n%s", args, want)
	}
}

// Nœud agent : pas de k3s.yaml, kubeconfig du kubelet qui pointe vers des fichiers, nom du
// nœud dans config.yaml. Le ctr échoue (image importée puis supprimée…) : recours au registre.
func TestLocalK3sAgentNodeFallsBackToRegistry(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script shell")
	}
	host := testRegistry(t, nil)
	pushTag(t, host+"/moi/web:1")
	tag, err := name.ParseReference(host + "/moi/web:1")
	if err != nil {
		t.Fatal(err)
	}
	desc, err := remote.Head(tag, remote.WithAuth(authn.Anonymous))
	if err != nil {
		t.Fatal(err)
	}
	srv := fakeK3s(t, host+"/moi/web:1", host+"/moi/web@"+desc.Digest.String())
	root := t.TempDir()
	agent := "/var/lib/rancher/k3s/agent/"
	writeFile(t, filepath.Join(root, agent, "server-ca.crt"), certPEM(srv), 0o600)
	kubeconfig := "clusters:\n- cluster:\n    certificate-authority: " + agent + "server-ca.crt\n    server: " + srv.URL +
		"\nusers:\n- user:\n    token: tok\n"
	writeFile(t, filepath.Join(root, agent, "kubelet.kubeconfig"), []byte(kubeconfig), 0o600)
	writeFile(t, filepath.Join(root, "etc/rancher/k3s/config.yaml"), []byte("node-name: noeud-2\n"), 0o600)
	fakeCtr(t, root, "", true)

	d, ok := DetectLocal(root)
	if !ok {
		t.Fatal("agent k3s non détecté")
	}
	c, err := OpenLocal(root, d)
	if err != nil {
		t.Fatal(err)
	}
	if c.NodeName != "noeud-2" {
		t.Fatalf("nœud %q", c.NodeName)
	}
	ctx := context.Background()
	cs, err := c.Containers(ctx)
	if err != nil || len(cs) != 1 || cs[0].Image != "127.0.0.1:1/autre/app:2" {
		t.Fatalf("pods de noeud-2 : %+v %v", cs, err)
	}
	// Le pod de noeud-2 vient d'un registre injoignable : l'échec dit aussi pourquoi l'export local n'a pas marché.
	_, err = c.SaveImage(ctx, cs[0].ImageID, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "export local") || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("erreur attendue avec la cause locale : %v", err)
	}

	// Même nœud vu comme noeud-1 : son image est dans le registre de test, le recours marche.
	c.NodeName = "noeud-1"
	cs, err = c.Containers(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("pods de noeud-1 : %+v %v", cs, err)
	}
	tar, err := c.SaveImage(ctx, cs[0].ImageID, t.TempDir())
	if err != nil {
		t.Fatalf("recours au registre : %v", err)
	}
	if _, err := tarball.ImageFromPath(tar, nil); err != nil {
		t.Fatal(err)
	}
}

func TestParseKubeconfigErrors(t *testing.T) {
	if _, err := ParseKubeconfig([]byte("clusters: []\n"), "/"); err == nil {
		t.Fatal("kubeconfig vide accepté")
	}
	b := "clusters:\n- cluster:\n    certificate-authority: /absent.crt\n    server: https://127.0.0.1:6443\nusers:\n- user:\n    token: x\n"
	if _, err := ParseKubeconfig([]byte(b), t.TempDir()); err == nil {
		t.Fatal("fichier de certificat absent accepté")
	}
}

// Sur un nœud : chaque réplique donne l'identifiant de son conteneur (pour qu'un Docker de
// la même machine les cède), et un Argonis qui lit déjà tout le cluster depuis un pod garde
// la main en mode auto.
func TestNodeYieldsToClusterReader(t *testing.T) {
	reader := false
	image, mode, readerNS := "ghcr.io/lightinn/argonis:1.4.0", "true", "argonis"
	var bindings []map[string]any // nil : liaisons RBAC illisibles (identité du kubelet)
	mux := http.NewServeMux()
	mux.HandleFunc("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", func(w http.ResponseWriter, _ *http.Request) {
		if bindings == nil {
			http.Error(w, "interdit", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": bindings})
	})
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("labelSelector") == "app.kubernetes.io/name=argonis" {
			if r.URL.Query().Has("limit") {
				t.Error("la liste des pods Argonis ne doit pas être tronquée")
			}
			var items []map[string]any
			if reader {
				items = append(items, map[string]any{
					"metadata": map[string]any{"name": "argonis-0", "namespace": readerNS},
					"spec": map[string]any{"serviceAccountName": "argonis", "containers": []map[string]any{
						{"name": "collector", "image": image, "env": []map[string]string{{"name": "ARGONIS_KUBERNETES", "value": mode}}},
					}},
					"status": map[string]any{"phase": "Running"},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
			return
		}
		rep := func(nm, cid string) map[string]any {
			return map[string]any{
				"metadata": map[string]any{"name": nm, "namespace": "prod", "ownerReferences": []map[string]string{{"kind": "ReplicaSet", "name": "web-7d9f8c6b5d"}}},
				"spec":     map[string]any{"containers": []map[string]string{{"name": "web", "image": "nginx:1"}}},
				"status": map[string]any{"phase": "Running", "containerStatuses": []map[string]any{
					{"name": "web", "imageID": "docker-pullable://nginx@sha256:aaa", "containerID": "docker://" + cid},
				}},
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{rep("web-7d9f8c6b5d-a", "c1"), rep("web-7d9f8c6b5d-b", "c2")}})
	})
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"metadata": map[string]string{"name": "n1"}, "status": map[string]any{"nodeInfo": map[string]string{"kubeletVersion": "v1.33.1+k3s1"}}}, {"metadata": map[string]string{"name": "n2"}}}})
	})
	c := kubeTest(t, mux)
	c.NodeName, c.YieldToCluster = "n1", true
	ctx := context.Background()

	cs, err := c.Containers(ctx)
	if err != nil || len(cs) != 1 || !cs[0].Pod || strings.Join(cs[0].RuntimeIDs, ",") != "c1,c2" || len(c.Warnings()) != 0 {
		t.Fatalf("répliques : %+v %v %v", cs, err, c.Warnings())
	}
	if _, _, all, versions := c.ClusterNodes(ctx); len(all) != 2 || len(versions) != 1 || versions["n1"] != "v1.33.1+k3s1" {
		t.Fatalf("nœud serveur qui lit ses pods : il liste les nœuds et leur version (%v %v)", all, versions)
	}

	reader = true
	cs, err = c.Containers(ctx)
	if err != nil || len(cs) != 0 {
		t.Fatalf("le nœud doit céder ses pods : %+v %v", cs, err)
	}
	if w := c.Warnings(); len(w) != 1 || !strings.Contains(w[0], "argonis/argonis-0") {
		t.Fatalf("avertissement attendu : %v", w)
	}
	// Le cluster est lu en entier par le chart : n2 n'est pas un angle mort.
	if _, _, all, _ := c.ClusterNodes(ctx); all != nil {
		t.Errorf("nœud qui cède ses pods : aucun nœud à déclarer sans Argonis (%v)", all)
	}

	// Imposteurs : le label seul ne suffit pas. Sur un agent (liaisons illisibles), l'image
	// officielle en mode cluster dans l'espace d'un locataire ne suffit pas non plus.
	for _, tc := range []struct{ image, mode, ns, why string }{
		{"busybox:1", "true", "argonis", "autre image"},
		{"ghcr.io/lightinn/argonis:1.4.0", "false", "argonis", "pas en mode cluster"},
		{"ghcr.io/lightinn/argonis:1.4.0", "true", "locataire", "hors de l'espace de la release"},
	} {
		image, mode, readerNS = tc.image, tc.mode, tc.ns
		if cs, err = c.Containers(ctx); err != nil || len(cs) != 1 {
			t.Fatalf("%s : le nœud ne doit pas céder (%+v %v)", tc.why, cs, err)
		}
	}
	c.ClusterNamespace = "locataire" // ARGONIS_CLUSTER_NAMESPACE : release installée là
	if cs, err = c.Containers(ctx); err != nil || len(cs) != 0 {
		t.Fatalf("espace de la release réglé : le nœud doit céder (%+v %v)", cs, err)
	}
	c.ClusterNamespace, readerNS = "", "argonis"
	image, mode = "registry.example.com/miroir/lightinn/argonis@sha256:abc", "true" // miroir : accepté
	// Liaisons lisibles : le compte de service doit être lié à un rôle de cluster.
	bindings = []map[string]any{{"subjects": []map[string]string{{"kind": "ServiceAccount", "name": "autre", "namespace": "argonis"}}}}
	if cs, err = c.Containers(ctx); err != nil || len(cs) != 1 {
		t.Fatalf("compte de service sans rôle de cluster : le nœud ne doit pas céder (%+v %v)", cs, err)
	}
	bindings = append(bindings, map[string]any{"subjects": []map[string]string{{"kind": "ServiceAccount", "name": "argonis", "namespace": "argonis"}}})
	if cs, err = c.Containers(ctx); err != nil || len(cs) != 0 {
		t.Fatalf("Argonis lié à un rôle de cluster : le nœud doit céder (%+v %v)", cs, err)
	}

	c.YieldToCluster = false // ARGONIS_K3S=true : rapportés quand même
	if cs, err = c.Containers(ctx); err != nil || len(cs) != 1 || len(c.Warnings()) != 0 {
		t.Fatalf("ARGONIS_K3S=true : %+v %v", cs, err)
	}
}

// Chaque distribution reconnue, sur une arborescence factice de nœud agent : détection,
// kubeconfig du kubelet (fichiers), nom du nœud, et export par son propre ctr et son socket.
func TestLocalDistros(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script shell")
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	srv := fakeK3s(t, "nginx:1.27", "docker.io/library/nginx@"+digest)
	src := randomTar(t)
	keyPEM := []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")
	host, _ := os.Hostname()
	for _, d := range Distros {
		t.Run(d.Name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "ca/server-ca.crt"), certPEM(srv), 0o600)
			kc := "clusters:\n- cluster:\n    certificate-authority: /ca/server-ca.crt\n    server: " + srv.URL + "\nusers:\n- user:\n    token: tok\n"
			writeFile(t, filepath.Join(root, d.AgentKubeconfig), []byte(kc), 0o600)
			want := strings.ToLower(host) // MicroK8s : le nom d'hôte
			if d.KubeletCert != "" {
				// La clé d'abord : le certificat est cherché parmi les blocs.
				writeFile(t, filepath.Join(root, d.KubeletCert), append(keyPEM, kubeletCert(t, "system:node:noeud-1")...), 0o600)
				want = "noeud-1"
			}
			argsFile := fakeCtrAt(t, filepath.Join(root, d.Ctr[0][0]), src, false)

			got, ok := DetectLocal(root)
			if !ok || got.Name != d.Name {
				t.Fatalf("détecté %q, attendu %q", got.Name, d.Name)
			}
			c, err := OpenLocal(root, got)
			if err != nil {
				t.Fatal(err)
			}
			if c.NodeName != want || !c.KubeletIdentity || c.Local == nil {
				t.Fatalf("nœud %q (attendu %q), kubelet %v, export %v", c.NodeName, want, c.KubeletIdentity, c.Local)
			}
			c.NodeName = "noeud-1"
			ctx := context.Background()
			cs, err := c.Containers(ctx)
			if err != nil || len(cs) != 1 {
				t.Fatalf("pods : %+v %v", cs, err)
			}
			if _, err := c.SaveImage(ctx, digest, t.TempDir()); err != nil {
				t.Fatal(err)
			}
			args, _ := os.ReadFile(argsFile)
			if !strings.Contains(string(args), "--address "+filepath.Join(root, d.Socket)+" --namespace k8s.io images export") {
				t.Fatalf("ctr appelé avec %s", args)
			}
		})
	}
}

// L'identité du cluster ne dépend que de son autorité : la clé ou un second certificat
// placés après ne la changent pas.
func TestCAIdentity(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ca := certPEM(srv)
	id := caIdentity(ca)
	if !strings.HasPrefix(id, "k8s-") || len(id) != len("k8s-")+8 {
		t.Fatalf("identité : %q", id)
	}
	key := []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")
	if got := caIdentity(append(append([]byte{}, key...), ca...)); got != id {
		t.Fatalf("clé avant le certificat : %q", got)
	}
	if caIdentity([]byte("rien")) != "" {
		t.Fatal("identité sans certificat")
	}
}

// Image k3s (k3d, k3s en conteneur) : « k3s ctr » y échoue, le lien ctr répond. La commande
// qui marche est retenue pour les images suivantes.
func TestCtrFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script shell")
	}
	root := t.TempDir()
	src := randomTar(t)
	brokenArgs := fakeCtrAt(t, filepath.Join(root, "bin/k3s"), src, true)
	okArgs := fakeCtrAt(t, filepath.Join(root, "bin/ctr"), src, false)
	d := Distro{Name: "k3s", Ctr: [][]string{{"/bin/k3s", "ctr"}, {"/usr/local/bin/ctr"}, {"/bin/ctr"}}}
	cmds := findCtr(root, d)
	if len(cmds) != 2 || cmds[0][1] != "ctr" || filepath.Base(cmds[1][0]) != "ctr" {
		t.Fatalf("commandes trouvées : %v", cmds)
	}
	x := &Ctr{Cmd: cmds[0], Fallback: cmds[1:], Socket: "/run/k3s/containerd/containerd.sock"}
	for i := range 2 {
		out := filepath.Join(t.TempDir(), "img.tar")
		if err := x.Export(context.Background(), "docker.io/library/nginx@sha256:aaa", "amd64", out); err != nil {
			t.Fatalf("export %d : %v", i, err)
		}
		if _, err := tarball.ImageFromPath(out, nil); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			_ = os.Remove(brokenArgs)
		}
	}
	if _, err := os.Stat(brokenArgs); err == nil {
		t.Error("la commande cassée est réessayée après qu'une autre a marché")
	}
	if b, _ := os.ReadFile(okArgs); !strings.Contains(string(b), "-- ") {
		t.Errorf("arguments : %s", b)
	}
}
