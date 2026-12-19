package web

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// affectedPkg décrit, pour un paquet, les versions touchées par une faille et la version qui la corrige.
type affectedPkg struct {
	Ecosystem string
	Name      string
	Ranges    []string // « de 1.0.0 à avant 1.2.3 »
	Fixed     []string
	Versions  []string // versions listées une à une (limité)
	MoreVers  int
}

const maxVersionsShown = 20

// affectedOf lit la section affected d'une fiche OSV brute.
func affectedOf(raw string) []affectedPkg {
	if raw == "" {
		return nil
	}
	var v struct {
		Affected []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
			Versions []string `json:"versions"`
		} `json:"affected"`
	}
	if json.Unmarshal([]byte(raw), &v) != nil {
		return nil
	}
	var out []affectedPkg
	for _, a := range v.Affected {
		p := affectedPkg{Ecosystem: a.Package.Ecosystem, Name: a.Package.Name}
		for _, r := range a.Ranges {
			p.addRange(r.Events)
		}
		p.Versions = a.Versions
		if len(p.Versions) > maxVersionsShown {
			p.MoreVers = len(p.Versions) - maxVersionsShown
			p.Versions = p.Versions[:maxVersionsShown]
		}
		if p.Name != "" {
			out = append(out, p)
		}
	}
	return out
}

// addRange décrit en clair les intervalles d'une plage OSV et note ses versions corrigées.
func (p *affectedPkg) addRange(events []map[string]string) {
	from := ""
	for _, e := range events {
		switch {
		case e["introduced"] != "":
			from = e["introduced"]
		case e["fixed"] != "":
			p.Ranges = append(p.Ranges, rangeText(from, "à avant "+e["fixed"]))
			if !slices.Contains(p.Fixed, e["fixed"]) {
				p.Fixed = append(p.Fixed, e["fixed"])
			}
			from = ""
		case e["last_affected"] != "":
			p.Ranges = append(p.Ranges, rangeText(from, "jusqu'à "+e["last_affected"]))
			from = ""
		}
	}
	if from != "" {
		p.Ranges = append(p.Ranges, rangeText(from, "et suivantes (pas de correctif connu)"))
	}
}

func rangeText(from, to string) string {
	if from == "" || from == "0" {
		return strings.TrimSpace("toutes les versions " + to)
	}
	return fmt.Sprintf("de %s %s", from, to)
}
