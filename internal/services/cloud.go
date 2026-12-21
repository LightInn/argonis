package services

import (
	"os"
	"path/filepath"
	"strings"
)

// Clouds dont l'adresse publique est traduite hors de la machine (NAT 1:1) : seule l'adresse
// privée du réseau virtuel est sur ses interfaces. L'absence d'adresse publique n'y prouve
// donc rien.
const (
	CloudAWS       = "aws"
	CloudGCP       = "gcp"
	CloudAzure     = "azure"
	CloudOracle    = "oracle"
	CloudAlibaba   = "alibaba"
	CloudTencent   = "tencent"
	CloudScaleway  = "scaleway"
	CloudOpenStack = "openstack"
	CloudIBM       = "ibm"
	CloudOutscale  = "outscale"
)

// cloudMarks : ce que l'un des champs DMI contient (en minuscules), par cloud. Azure se
// reconnaît à « Microsoft Corporation », comme un Hyper-V local : celui-ci n'est alors pas
// rétrogradé non plus, ce qui est le côté prudent.
var cloudMarks = []struct{ mark, cloud string }{
	{"amazon ec2", CloudAWS},
	{"google compute engine", CloudGCP},
	{"google", CloudGCP},
	{"microsoft corporation", CloudAzure},
	{"oraclecloud.com", CloudOracle},
	{"alibaba cloud", CloudAlibaba},
	{"tencent cloud", CloudTencent},
	{"scaleway", CloudScaleway},
	{"openstack", CloudOpenStack},
	{"ibmcloud", CloudIBM},      // IBM Cloud VPC : chassis_asset_tag « ibmcloud »
	{"outscale", CloudOutscale}, // sys_vendor « 3DS Outscale »
}

// dmiFields : les fichiers de /sys/class/dmi/id lus, lisibles sans root.
var dmiFields = []string{"sys_vendor", "board_vendor", "chassis_asset_tag", "product_name", "product_version"}

// Cloud : le cloud à NAT 1:1 qui héberge la machine, d'après ses fichiers DMI et, pour les
// anciennes instances Xen d'AWS, /sys/hypervisor/uuid (« ec2… ») ; "" : aucun reconnu.
// Rien n'est exécuté.
func Cloud(root string) string {
	for _, f := range dmiFields {
		b, err := os.ReadFile(filepath.Join(root, "sys", "class", "dmi", "id", f))
		if err != nil {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(string(b)))
		for _, m := range cloudMarks {
			if strings.Contains(v, m.mark) {
				return m.cloud
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, "sys", "hypervisor", "uuid")); err == nil && strings.HasPrefix(strings.ToLower(string(b)), "ec2") {
		return CloudAWS
	}
	return ""
}

// ValidCloud : une valeur de Cloud, ou "".
func ValidCloud(c string) bool {
	if c == "" {
		return true
	}
	for _, m := range cloudMarks {
		if m.cloud == c {
			return true
		}
	}
	return false
}
