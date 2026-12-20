package check

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// IgnoreFile : le fichier d'exceptions lu à la racine du dossier analysé.
const IgnoreFile = ".argonis-ignore"

// Ignore : une faille écartée du verdict, avec sa raison. Elle reste listée, jamais cachée.
type Ignore struct {
	ID      string    `json:"id"`      // identifiant de la fiche (GHSA-…, DEBIAN-CVE-…) ou CVE
	Reason  string    `json:"reason"`  // pourquoi : relu en revue de code
	Expires time.Time `json:"expires"` // zéro : sans fin ; après cette date, l'exception ne compte plus
	Source  string    `json:"source"`  // fichier:ligne, ou --ignore
	Matched int       `json:"matched"` // constats bloquants qu'elle a écartés
}

// Expired : la date d'expiration est passée (l'exception vaut jusqu'au jour inclus).
func (x Ignore) Expired(now time.Time) bool {
	return !x.Expires.IsZero() && now.After(x.Expires.AddDate(0, 0, 1))
}

// Matches : l'exception désigne la fiche du constat, ou l'une de ses CVE.
func (x Ignore) Matches(f *store.Finding) bool {
	return strings.EqualFold(x.ID, f.VulnID) || slices.ContainsFunc(f.CVEs, func(c string) bool { return strings.EqualFold(x.ID, c) })
}

var ignoreDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// ParseIgnores lit un fichier d'exceptions, une par ligne :
//
//	# identifiant   [expiration AAAA-MM-JJ]   raison
//	CVE-2026-1111   2027-03-31   merge() n'est jamais appelé sur une entrée utilisateur
//	GHSA-xxxx-yyyy-zzzz          faux positif : paquet de test embarqué par erreur
//
// Les lignes vides et celles qui commencent par # sont ignorées. La raison est obligatoire :
// une exception sans justification ne se relit pas.
func ParseIgnores(r io.Reader, name string) ([]Ignore, error) {
	var out []Ignore
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		x := Ignore{ID: fields[0], Source: fmt.Sprintf("%s:%d", name, n)}
		rest := fields[1:]
		if len(rest) > 0 && ignoreDate.MatchString(rest[0]) {
			d, err := time.Parse(time.DateOnly, rest[0])
			if err != nil {
				return nil, fmt.Errorf("%s : date %q illisible", x.Source, rest[0])
			}
			x.Expires, rest = d, rest[1:]
		}
		x.Reason = strings.Join(rest, " ")
		if x.Reason == "" {
			return nil, fmt.Errorf("%s : %s sans raison (identifiant, expiration facultative AAAA-MM-JJ, puis la raison)", x.Source, x.ID)
		}
		out = append(out, x)
	}
	return out, sc.Err()
}

// CLIIgnores : les identifiants donnés par --ignore (séparés par des virgules).
func CLIIgnores(list string) []Ignore {
	var out []Ignore
	for id := range strings.SplitSeq(list, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, Ignore{ID: id, Reason: "écartée par --ignore", Source: "--ignore"})
		}
	}
	return out
}
