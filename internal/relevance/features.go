package relevance

import (
	"encoding/json"
	"strings"
)

// FeaturesVersion change quand l'extraction ci-dessous évolue : les failles déjà
// stockées sont alors réanalysées. 3 : les fiches sans résumé (DEBIAN-CVE-*) en reçoivent
// un, tiré de leurs détails.
const FeaturesVersion = 3

// Features sont les attributs d'une fiche de faille utiles à l'analyse de pertinence.
type Features struct {
	// AV est le vecteur d'attaque CVSS le plus permissif : N (réseau), A (adjacent),
	// L (local), P (physique), ou vide si inconnu.
	AV string
	// Imports donne, par module Go (ou "stdlib"), les packages qui contiennent le code
	// vulnérable (champ ecosystem_specific.imports d'OSV).
	Imports map[string][]string
	// Minor liste les distributions (« Debian:13 ») dont l'équipe sécurité classe la faille
	// « sans importance » pour son paquet (champ ecosystem_specific.urgency d'OSV) : pas d'effet
	// de sécurité tel que la distribution le construit, elle ne sera pas corrigée.
	Minor []string
}

type osvDoc struct {
	Severity []struct {
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Severity []struct {
			Score string `json:"score"`
		} `json:"severity"`
		EcosystemSpecific struct {
			Imports []struct {
				Path string `json:"path"`
			} `json:"imports"`
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// ParseFeatures extrait les attributs d'une fiche OSV au format JSON.
func ParseFeatures(raw string) Features {
	var f Features
	if raw == "" {
		return f
	}
	var d osvDoc
	if json.Unmarshal([]byte(raw), &d) != nil {
		return f
	}
	best := -1
	see := func(vec string) {
		if r := avRank(vec); r > best {
			best, f.AV = r, avOf(vec)
		}
	}
	for _, s := range d.Severity {
		see(s.Score)
	}
	for _, a := range d.Affected {
		for _, s := range a.Severity {
			see(s.Score)
		}
		for _, im := range a.EcosystemSpecific.Imports {
			f.addImport(a.Package.Name, im.Path)
		}
		if a.EcosystemSpecific.Urgency == "unimportant" && a.Package.Ecosystem != "" {
			f.Minor = appendUnique(f.Minor, a.Package.Ecosystem)
		}
	}
	return f
}

// addImport note un package Go vulnérable du module name.
func (f *Features) addImport(name, path string) {
	if path == "" {
		return
	}
	if f.Imports == nil {
		f.Imports = map[string][]string{}
	}
	f.Imports[name] = appendUnique(f.Imports[name], path)
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func avOf(vec string) string {
	i := strings.Index(vec, "/AV:")
	if i < 0 || i+4 >= len(vec) {
		return ""
	}
	return vec[i+4 : i+5]
}

func avRank(vec string) int {
	switch avOf(vec) {
	case "N":
		return 4
	case "A":
		return 3
	case "L":
		return 2
	case "P":
		return 1
	}
	return -1
}
