package incus

import (
	"encoding/base64"
	"errors"

	"gopkg.in/yaml.v3"
)

// Kubeconfig est l'essentiel d'un fichier kubeconfig (k3s : /etc/rancher/k3s/k3s.yaml).
type Kubeconfig struct {
	CA, Cert, Key []byte
	Token         string
}

// ParseKubeconfig lit le premier cluster et le premier utilisateur.
func ParseKubeconfig(b []byte) (Kubeconfig, error) {
	var f struct {
		Clusters []struct {
			Cluster struct {
				CA string `yaml:"certificate-authority-data"`
			} `yaml:"cluster"`
		} `yaml:"clusters"`
		Users []struct {
			User struct {
				Cert  string `yaml:"client-certificate-data"`
				Key   string `yaml:"client-key-data"`
				Token string `yaml:"token"`
			} `yaml:"user"`
		} `yaml:"users"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		return Kubeconfig{}, err
	}
	if len(f.Clusters) == 0 || len(f.Users) == 0 {
		return Kubeconfig{}, errors.New("kubeconfig sans cluster ou sans utilisateur")
	}
	dec := func(s string) []byte { d, _ := base64.StdEncoding.DecodeString(s); return d }
	u := f.Users[0].User
	k := Kubeconfig{CA: dec(f.Clusters[0].Cluster.CA), Cert: dec(u.Cert), Key: dec(u.Key), Token: u.Token}
	if len(k.CA) == 0 || (len(k.Cert) == 0 && k.Token == "") {
		return k, errors.New("kubeconfig incomplet")
	}
	return k, nil
}
