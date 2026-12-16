package kube

import (
	"encoding/base64"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"gopkg.in/yaml.v3"
)

// DefaultRegistriesFile : où k3s lit les identifiants de ses registres privés. Les nœuds
// k3s tirent leurs images avec ce fichier, sans imagePullSecrets : le collecteur (root, sur
// la même machine) peut le lire pour télécharger les mêmes images.
const DefaultRegistriesFile = "/etc/rancher/k3s/registries.yaml"

// RegistriesKeychain lit un registries.yaml de k3s (configs.<hôte>.auth). Fichier absent,
// illisible ou mal formé : trousseau vide, jamais d'erreur. Les identifiants ne sont ni
// journalisés ni renvoyés dans une erreur.
func RegistriesKeychain(path string) authn.Keychain {
	kc := secretKeychain{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return kc
	}
	var f struct {
		Configs map[string]struct {
			Auth struct {
				Username string `yaml:"username"`
				Password string `yaml:"password"`
				Auth     string `yaml:"auth"`
			} `yaml:"auth"`
		} `yaml:"configs"`
	}
	if yaml.Unmarshal(raw, &f) != nil {
		return kc
	}
	for host, c := range f.Configs {
		ac := authn.AuthConfig{Username: c.Auth.Username, Password: c.Auth.Password}
		if ac.Username == "" && c.Auth.Auth != "" {
			if b, err := base64.StdEncoding.DecodeString(c.Auth.Auth); err == nil {
				ac.Username, ac.Password, _ = strings.Cut(string(b), ":")
			}
		}
		if ac.Username != "" {
			kc[host] = ac
		}
	}
	return kc
}
