package kube

// Argonis installé en service sur un nœud k3s (ou RKE2, k0s, MicroK8s, kubeadm) : le cluster est lu avec le
// kubeconfig du nœud, seuls les pods de ce nœud sont rapportés, et leurs images sont
// exportées du containerd du nœud par son propre `ctr`, sans passer par le registre.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Distro décrit où une distribution Kubernetes « tout-en-un » range ses fichiers sur un nœud.
type Distro struct {
	Name string
	// Kubeconfig : celui de l'administrateur, présent sur les nœuds serveurs seulement.
	Kubeconfig string
	// AgentKubeconfig : l'identité du kubelet, présente sur tous les nœuds. Ses droits
	// suffisent : lire les pods et services, et les secrets des pods du nœud.
	AgentKubeconfig string
	// KubeletCert : certificat client du kubelet, dont le CN (« system:node:nom ») donne le nom du nœud.
	KubeletCert string
	// Config : fichier de configuration (« node-name »).
	Config string
	// Socket : le containerd du nœud.
	Socket string
	// Ctr : commandes candidates pour `ctr` (la première trouvée sert).
	Ctr [][]string
}

const ctrCmd = "ctr" // sous-commande de k3s et de k0s

// Distros : les distributions reconnues, dans l'ordre de détection. Toutes rangent les
// images des pods dans un containerd, espace de noms k8s.io ; leurs chemins sont ceux de
// leur documentation. kubeadm vient en dernier : ses fichiers sont les plus génériques.
var Distros = []Distro{
	{
		Name:            "k3s",
		Kubeconfig:      "/etc/rancher/k3s/k3s.yaml",
		AgentKubeconfig: "/var/lib/rancher/k3s/agent/kubelet.kubeconfig",
		KubeletCert:     "/var/lib/rancher/k3s/agent/client-kubelet.crt",
		Config:          "/etc/rancher/k3s/config.yaml",
		Socket:          "/run/k3s/containerd/containerd.sock",
		// « k3s ctr » passe par l'enveloppe du binaire installé ; le binaire interne des images
		// k3s (k3d, k3s en conteneur) ne le connaît pas (« No help topic for 'ctr' », vu sur
		// v1.33.1+k3s1) mais répond sous le lien ctr que l'installeur et l'image posent.
		Ctr: [][]string{{"/usr/local/bin/k3s", ctrCmd}, {"/usr/bin/k3s", ctrCmd}, {"/usr/local/bin/ctr"}, {"/bin/ctr"}, {"k3s", ctrCmd}},
	},
	{
		Name:            "rke2",
		Kubeconfig:      "/etc/rancher/rke2/rke2.yaml",
		AgentKubeconfig: "/var/lib/rancher/rke2/agent/kubelet.kubeconfig",
		KubeletCert:     "/var/lib/rancher/rke2/agent/client-kubelet.crt",
		Config:          "/etc/rancher/rke2/config.yaml",
		Socket:          "/run/k3s/containerd/containerd.sock",
		Ctr:             [][]string{{"/var/lib/rancher/rke2/bin/ctr"}},
	},
	{
		// k0s : admin.conf sur un contrôleur, kubelet.conf sur un worker (un contrôleur sans
		// --enable-worker n'a pas de pods).
		Name:            "k0s",
		Kubeconfig:      "/var/lib/k0s/pki/admin.conf",
		AgentKubeconfig: "/var/lib/k0s/kubelet.conf",
		KubeletCert:     "/var/lib/k0s/kubelet/pki/kubelet-client-current.pem",
		Socket:          "/run/k0s/containerd.sock",
		Ctr:             [][]string{{"/usr/local/bin/k0s", ctrCmd}, {"/usr/bin/k0s", ctrCmd}, {"k0s", ctrCmd}},
	},
	{
		// MicroK8s (snap) : le kubelet s'authentifie par jeton, le nom du nœud est le nom d'hôte.
		Name:            "microk8s",
		Kubeconfig:      "/var/snap/microk8s/current/credentials/client.config",
		AgentKubeconfig: "/var/snap/microk8s/current/credentials/kubelet.config",
		Socket:          "/var/snap/microk8s/common/run/containerd.sock",
		Ctr:             [][]string{{"/snap/microk8s/current/bin/ctr"}},
	},
	{
		// kubeadm (Kubernetes standard) avec containerd ; sous CRI-O, pas de ctr : le registre sert.
		Name:            "kubeadm",
		Kubeconfig:      "/etc/kubernetes/admin.conf",
		AgentKubeconfig: "/etc/kubernetes/kubelet.conf",
		KubeletCert:     "/var/lib/kubelet/pki/kubelet-client-current.pem",
		Socket:          "/run/containerd/containerd.sock",
		Ctr:             [][]string{{"/usr/bin/ctr"}, {"/usr/local/bin/ctr"}},
	},
}

// DetectLocal dit si un nœud Kubernetes (k3s, RKE2, k0s, MicroK8s, kubeadm) tourne sur la machine montée en root : un de ses
// kubeconfig est présent. Le socket containerd seul ne suffit pas : sans kubeconfig, ni
// projet, ni charge de travail, ni exposition.
func DetectLocal(root string) (Distro, bool) {
	for _, d := range Distros {
		for _, p := range []string{d.Kubeconfig, d.AgentKubeconfig} {
			if _, err := os.Stat(filepath.Join(root, p)); err == nil {
				return d, true
			}
		}
	}
	return Distro{}, false
}

// OpenLocal ouvre le cluster du nœud local : kubeconfig de l'administrateur s'il est là
// (serveur), sinon celui du kubelet (agent). Le client ne lit que les pods de ce nœud et
// exporte leurs images du containerd local.
func OpenLocal(root string, d Distro) (*Client, error) {
	kc, err := localKubeconfig(root, d)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(kc.Server)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%s : adresse de l'API illisible (%q)", d.Name, kc.Server)
	}
	cl, err := WithClientCert(kc.Server, kc.CA, kc.Cert, kc.Key, kc.Token, u.Hostname())
	if err != nil {
		return nil, fmt.Errorf("%s : %w", d.Name, err)
	}
	cl.NodeName, cl.KubeletIdentity, cl.Kubeconfig = NodeName(root, d), kc.Kubelet, kc.Path
	if cmds := findCtr(root, d); len(cmds) > 0 {
		cl.Local = &Ctr{Cmd: cmds[0], Fallback: cmds[1:], Socket: filepath.Join(root, d.Socket)}
	}
	return cl, nil
}

// Kubeconfig : l'essentiel d'un kubeconfig, certificats lus (données en ligne ou fichiers).
type Kubeconfig struct {
	Server        string
	CA, Cert, Key []byte
	Token         string
	// Path : le fichier lu, chemin de la machine (localKubeconfig).
	Path string
	// Kubelet : identité du kubelet (nœud agent). Elle lit pods et services, mais ni les
	// Ingress ni les charges de travail (labels Flux, Argo CD, Helm).
	Kubelet bool
}

// localKubeconfig lit le premier kubeconfig utilisable de la distribution.
func localKubeconfig(root string, d Distro) (Kubeconfig, error) {
	var errs []error
	for _, p := range []string{d.Kubeconfig, d.AgentKubeconfig} {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		kc, err := ParseKubeconfig(b, root)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", p, err))
			continue
		}
		kc.Kubelet, kc.Path = p == d.AgentKubeconfig, p
		return kc, nil
	}
	return Kubeconfig{}, fmt.Errorf("%s : aucun kubeconfig utilisable : %w", d.Name, errors.Join(errs...))
}

// ParseKubeconfig lit le premier cluster et le premier utilisateur d'un kubeconfig. Les
// chemins de fichiers (kubeconfig du kubelet) sont lus sous root.
func ParseKubeconfig(b []byte, root string) (Kubeconfig, error) {
	var f struct {
		Clusters []struct {
			Cluster struct {
				Server string `yaml:"server"`
				CAData string `yaml:"certificate-authority-data"`
				CA     string `yaml:"certificate-authority"`
			} `yaml:"cluster"`
		} `yaml:"clusters"`
		Users []struct {
			User struct {
				CertData string `yaml:"client-certificate-data"`
				Cert     string `yaml:"client-certificate"`
				KeyData  string `yaml:"client-key-data"`
				Key      string `yaml:"client-key"`
				Token    string `yaml:"token"`
			} `yaml:"user"`
		} `yaml:"users"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		return Kubeconfig{}, err
	}
	if len(f.Clusters) == 0 || len(f.Users) == 0 {
		return Kubeconfig{}, errors.New("kubeconfig sans cluster ou sans utilisateur")
	}
	var errs []error
	read := func(data, file string) []byte {
		if data != "" {
			d, err := base64.StdEncoding.DecodeString(data)
			errs = append(errs, err)
			return d
		}
		if file == "" {
			return nil
		}
		d, err := os.ReadFile(filepath.Join(root, file))
		errs = append(errs, err)
		return d
	}
	c, u := f.Clusters[0].Cluster, f.Users[0].User
	kc := Kubeconfig{
		Server: c.Server, CA: read(c.CAData, c.CA),
		Cert: read(u.CertData, u.Cert), Key: read(u.KeyData, u.Key), Token: u.Token,
	}
	if err := errors.Join(errs...); err != nil {
		return kc, err
	}
	if len(kc.CA) == 0 || (len(kc.Cert) == 0 && kc.Token == "") {
		return kc, errors.New("kubeconfig incomplet")
	}
	return kc, nil
}

// NodeName : le nom du nœud dans le cluster. Le CN du certificat du kubelet
// (« system:node:nom ») fait foi ; à défaut « node-name » de la configuration, puis le nom
// d'hôte (en minuscules, comme k3s).
func NodeName(root string, d Distro) string {
	if d.KubeletCert != "" {
		if n := certNodeName(filepath.Join(root, d.KubeletCert)); n != "" {
			return n
		}
	}
	if b, err := readOpt(root, d.Config); err == nil {
		var c struct {
			NodeName string `yaml:"node-name"`
		}
		if yaml.Unmarshal(b, &c) == nil && c.NodeName != "" {
			return c.NodeName
		}
	}
	h, _ := os.Hostname()
	return strings.ToLower(h)
}

// certNodeName : le nœud que nomme un certificat de kubelet (« system:node:nom »), "" sinon.
func certNodeName(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	// kubelet-client-current.pem (k0s, kubeadm) porte la clé à côté du certificat.
	for blk, rest := pem.Decode(b); blk != nil; blk, rest = pem.Decode(rest) {
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return ""
		}
		n, ok := strings.CutPrefix(cert.Subject.CommonName, "system:node:")
		if !ok {
			return ""
		}
		return n
	}
	return ""
}

// readOpt lit un fichier facultatif de la distribution ("" : pas de tel fichier).
func readOpt(root, p string) ([]byte, error) {
	if p == "" {
		return nil, os.ErrNotExist
	}
	return os.ReadFile(filepath.Join(root, p))
}

// findCtr rend les commandes `ctr` disponibles de la distribution, dans son ordre de préférence.
func findCtr(root string, d Distro) [][]string {
	var out [][]string
	for _, cmd := range d.Ctr {
		if filepath.IsAbs(cmd[0]) {
			p := filepath.Join(root, cmd[0])
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				out = append(out, append([]string{p}, cmd[1:]...))
			}
			continue
		}
		if p, err := exec.LookPath(cmd[0]); err == nil {
			out = append(out, append([]string{p}, cmd[1:]...))
		}
	}
	return out
}

// LocalImages exporte une image du magasin du nœud en archive tar (format de `docker save`,
// lisible par l'analyse d'images).
type LocalImages interface {
	Export(ctx context.Context, ref, arch, path string) error
}

// Ctr exporte par le `ctr` du nœud, dans l'espace de noms de containerd où vivent les
// images des pods (k8s.io). Aucune dépendance Go : la commande est celle que k3s fournit.
type Ctr struct {
	Cmd []string // ex. {"/usr/local/bin/k3s", "ctr"}
	// Fallback : les autres commandes trouvées, essayées dans l'ordre si Cmd échoue ; la
	// première qui réussit est retenue pour la suite.
	Fallback [][]string
	Socket   string
	mu       sync.Mutex
}

// Export écrit l'image ref (nom ou condensat connu de containerd) dans path, pour
// l'architecture du nœud seulement (les autres ne sont pas téléchargées).
func (x *Ctr) Export(ctx context.Context, ref, arch, path string) error {
	x.mu.Lock()
	cmds := append([][]string{x.Cmd}, x.Fallback...)
	x.mu.Unlock()
	var first error
	for i, cmd := range cmds {
		err := x.export(ctx, cmd, ref, arch, path)
		if err == nil {
			if i > 0 { // cette commande marche : elle passe devant pour les images suivantes
				x.mu.Lock()
				x.Cmd, x.Fallback = cmd, append(append([][]string{}, cmds[:i]...), cmds[i+1:]...)
				x.mu.Unlock()
			}
			return nil
		}
		first = cmp.Or(first, err)
	}
	return first
}

func (x *Ctr) export(ctx context.Context, cmd []string, ref, arch, path string) error {
	args := append(append([]string{}, cmd[1:]...),
		"--address", x.Socket, "--namespace", "k8s.io",
		"images", "export", "--platform", "linux/"+arch, "--", path, ref)
	c := exec.CommandContext(ctx, cmd[0], args...) //nolint:gosec // commande fixe de la distribution, référence tirée de l'API
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return fmt.Errorf("%s images export %s : %w : %s", filepath.Base(cmd[0]), ref, err, msg)
	}
	return nil
}
