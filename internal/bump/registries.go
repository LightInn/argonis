package bump

import (
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"gopkg.in/yaml.v3"
)

// RegistriesFiles : où k3s et RKE2 rangent les identifiants de leurs registres.
var RegistriesFiles = []string{"/etc/rancher/k3s/registries.yaml", "/etc/rancher/rke2/registries.yaml"}

// RegistriesKeychain lit les identifiants des registres privés déclarés à k3s ou RKE2
// (section configs.<registre>.auth). Relu à chaque demande : un fichier modifié est pris
// en compte sans redémarrer.
func RegistriesKeychain(paths ...string) authn.Keychain { return registriesKeychain(paths) }

type registriesKeychain []string

type registriesFile struct {
	Configs map[string]struct {
		Auth struct {
			Username      string `yaml:"username"`
			Password      string `yaml:"password"`
			Auth          string `yaml:"auth"`
			IdentityToken string `yaml:"identity_token"`
		} `yaml:"auth"`
	} `yaml:"configs"`
}

func (k registriesKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	host := r.RegistryStr()
	for _, p := range k {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var f registriesFile
		if yaml.Unmarshal(b, &f) != nil {
			continue
		}
		for name, c := range f.Configs {
			name = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(name, "https://"), "http://"), "/")
			if name != host {
				continue
			}
			a := c.Auth
			if a.Username == "" && a.Auth == "" && a.IdentityToken == "" {
				continue
			}
			return authn.FromConfig(authn.AuthConfig{Username: a.Username, Password: a.Password, Auth: a.Auth, IdentityToken: a.IdentityToken}), nil
		}
	}
	return authn.Anonymous, nil
}
