package osv

import (
	"slices"
	"strings"

	"github.com/google/osv-scalibr/semantic"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// Niveaux de sévérité, du plus grave au moins grave.
const (
	Critical = "CRITICAL"
	High     = "HIGH"
	Medium   = "MEDIUM"
	Low      = "LOW"
	Unknown  = "UNKNOWN"
)

// Severities liste les niveaux dans l'ordre d'affichage.
var Severities = []string{Critical, High, Medium, Low, Unknown}

// SeverityRank donne un rang de tri (0 = le plus grave).
func SeverityRank(s string) int {
	if i := slices.Index(Severities, s); i >= 0 {
		return i
	}
	return len(Severities)
}

// Severity calcule le niveau et le score CVSS (0 si inconnu) d'une faille.
// Ordre de préférence : vecteur CVSS, puis niveau déclaré par la base (GHSA),
// puis priorité Ubuntu.
func Severity(v *osvschema.Vulnerability) (string, float64) {
	sevs := slices.Clone(v.GetSeverity())
	for _, a := range v.GetAffected() {
		sevs = append(sevs, a.GetSeverity()...)
	}
	best := -1.0
	for _, s := range sevs {
		if sc, ok := cvssScore(s); ok && sc > best {
			best = sc
		}
	}
	if best >= 0 {
		return levelFromScore(best), best
	}
	if l := databaseSeverity(v); l != "" {
		return l, 0
	}
	for _, s := range sevs {
		if s.GetType() == osvschema.Severity_Ubuntu {
			return levelFromText(s.GetScore()), 0
		}
	}
	return Unknown, 0
}

func cvssScore(s *osvschema.Severity) (float64, bool) {
	vec := s.GetScore()
	switch s.GetType() {
	case osvschema.Severity_CVSS_V3:
		if strings.HasPrefix(vec, "CVSS:3.0/") {
			c, err := gocvss30.ParseVector(vec)
			if err != nil {
				return 0, false
			}
			return c.BaseScore(), true
		}
		c, err := gocvss31.ParseVector(vec)
		if err != nil {
			return 0, false
		}
		return c.BaseScore(), true
	case osvschema.Severity_CVSS_V4:
		c, err := gocvss40.ParseVector(vec)
		if err != nil {
			return 0, false
		}
		return c.Score(), true
	default: // v2 et sévérités propres à une distribution : pas de score retenu
		return 0, false
	}
}

func levelFromScore(s float64) string {
	switch {
	case s >= 9:
		return Critical
	case s >= 7:
		return High
	case s >= 4:
		return Medium
	case s > 0:
		return Low
	}
	return Unknown
}

func levelFromText(t string) string {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "CRITICAL":
		return Critical
	case "HIGH", "IMPORTANT":
		return High
	case "MODERATE", "MEDIUM":
		return Medium
	case "LOW", "NEGLIGIBLE":
		return Low
	}
	return Unknown
}

func databaseSeverity(v *osvschema.Vulnerability) string {
	if f, ok := v.GetDatabaseSpecific().GetFields()["severity"]; ok {
		if l := levelFromText(f.GetStringValue()); l != Unknown {
			return l
		}
	}
	for _, a := range v.GetAffected() {
		if f, ok := a.GetDatabaseSpecific().GetFields()["severity"]; ok {
			if l := levelFromText(f.GetStringValue()); l != Unknown {
				return l
			}
		}
	}
	return ""
}

// CVEs renvoie les identifiants CVE liés à la faille (son id, ses alias, son amont).
func CVEs(v *osvschema.Vulnerability) []string {
	var out []string
	add := func(id string) {
		if strings.HasPrefix(id, "CVE-") && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	add(v.GetId())
	for _, a := range v.GetAliases() {
		add(a)
	}
	for _, u := range v.GetUpstream() {
		add(u)
	}
	// Les fiches Debian et Ubuntu sont nommées d'après la CVE (DEBIAN-CVE-…, UBUNTU-CVE-…).
	if i := strings.Index(v.GetId(), "CVE-"); i > 0 {
		add(v.GetId()[i:])
	}
	return out
}

// FixedVersion renvoie la plus petite version corrigée supérieure à la version
// installée, pour ce paquet. Chaîne vide si aucun correctif n'est publié.
func FixedVersion(v *osvschema.Vulnerability, p Package) string {
	fixes := fixedEvents(v, p)
	if len(fixes) == 0 {
		return ""
	}
	cur, err := semantic.Parse(p.Version, p.Ecosystem)
	if err != nil {
		return strings.Join(fixes, ", ")
	}
	best := ""
	var bestV semantic.Version
	for _, f := range fixes {
		fv, err := semantic.Parse(f, p.Ecosystem)
		if err != nil || !less(cur, fv) {
			continue // illisible, ou correctif plus ancien que la version installée : autre branche
		}
		if best == "" || less(fv, bestV) {
			best, bestV = f, fv
		}
	}
	// Aucun correctif au-dessus de la version installée : on n'en invente pas.
	return best
}

// less dit si a précède strictement b (faux si elles ne se comparent pas).
func less(a, b semantic.Version) bool {
	c, err := a.Compare(b)
	return err == nil && c < 0
}

// fixedEvents liste, sans doublon, les versions « fixed » des plages non git qui
// concernent ce paquet.
func fixedEvents(v *osvschema.Vulnerability, p Package) []string {
	var fixes []string
	for _, a := range v.GetAffected() {
		if !samePackage(a.GetPackage(), p) {
			continue
		}
		for _, r := range a.GetRanges() {
			if r.GetType() != osvschema.Range_GIT {
				fixes = addFixed(fixes, r.GetEvents())
			}
		}
	}
	return fixes
}

// addFixed ajoute à fixes les versions « fixed » des événements qu'il n'a pas encore.
func addFixed(fixes []string, events []*osvschema.Event) []string {
	for _, e := range events {
		if e.GetFixed() != "" && !slices.Contains(fixes, e.GetFixed()) {
			fixes = append(fixes, e.GetFixed())
		}
	}
	return fixes
}

func samePackage(ap *osvschema.Package, p Package) bool {
	if ap == nil || ap.GetName() != p.Name {
		return false
	}
	// "Ubuntu:24.04:LTS" et "Ubuntu:24.04", "Debian:12" et "Debian" : on compare l'écosystème de base
	// et, si les deux la donnent, la version de la distribution.
	a := strings.Split(ap.GetEcosystem(), ":")
	b := strings.Split(p.Ecosystem, ":")
	if !strings.EqualFold(a[0], b[0]) {
		return false
	}
	if len(a) > 1 && len(b) > 1 {
		return releaseOf(a) == releaseOf(b)
	}
	return true
}

func releaseOf(parts []string) string {
	for _, p := range parts[1:] {
		if p != "LTS" && p != "Pro" {
			return p
		}
	}
	return ""
}
