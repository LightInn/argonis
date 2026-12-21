package check

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// Rapport Code Quality de GitLab (artifacts:reports:codequality) : une liste de problèmes au
// format de Code Climate réduit. GitLab le montre dans la merge request, en disant ce qui est
// nouveau ou résolu par rapport à la branche cible ; il existe dans toutes les éditions, quand le
// rapport d'analyse des dépendances demande GitLab Ultimate.

// cqIssue : un problème du rapport (champs exigés par GitLab : description, check_name,
// fingerprint, severity, location.path, location.lines.begin).
type cqIssue struct {
	Type        string     `json:"type"`
	CheckName   string     `json:"check_name"`
	Description string     `json:"description"`
	Categories  []string   `json:"categories"`
	Severity    string     `json:"severity"`
	Fingerprint string     `json:"fingerprint"`
	Location    cqLocation `json:"location"`
}

type cqLocation struct {
	Path  string  `json:"path"`
	Lines cqLines `json:"lines"`
}

type cqLines struct {
	Begin int `json:"begin"`
}

// Gravités de Code Quality.
const (
	cqBlocker  = "blocker"
	cqCritical = "critical"
	cqMajor    = "major"
	cqMinor    = "minor"
	cqInfo     = "info"
)

func writeCodeQuality(w io.Writer, rs []*Result, all bool) error {
	out := []cqIssue{}
	for _, r := range rs {
		out = r.addCodeQuality(out, all)
	}
	uniqueFingerprints(out)
	return encode(w, out)
}

// uniqueFingerprints : l'empreinte d'un problème ne dit pas la version (une montée de version qui
// ne corrige pas reste le même problème, comme dans la référence) ; deux versions du même paquet
// au même emplacement la partageraient, et GitLab n'en garderait qu'une : la seconde prend un
// rang.
func uniqueFingerprints(issues []cqIssue) {
	seen := map[string]int{}
	for i := range issues {
		fp := issues[i].Fingerprint
		if n := seen[fp]; n > 0 {
			sum := sha256.Sum256([]byte(fp + "|" + strconv.Itoa(n)))
			issues[i].Fingerprint = hex.EncodeToString(sum[:16])
		}
		seen[fp]++
	}
}

// addCodeQuality ajoute un problème par constat listé (pertinents, ou tous avec all).
func (r *Result) addCodeQuality(out []cqIssue, all bool) []cqIssue {
	block := map[*store.Finding]bool{}
	for _, f := range r.Blocking {
		block[f] = true
	}
	ignored := map[*store.Finding]*Ignore{}
	for _, x := range r.Ignored {
		ignored[x.Finding] = x.Rule
	}
	for _, f := range r.listed(all) {
		loc := r.location(f)
		if loc == "" {
			loc = "."
		}
		desc := fmt.Sprintf("%s %s : %s", f.Package, f.Version, f.VulnID)
		if f.Summary != "" {
			desc += ", " + f.Summary
		}
		if f.Fixed != "" {
			desc += ". Corrigé en " + f.Fixed
		} else {
			desc += ". Aucun correctif publié"
		}
		desc += fmt.Sprintf(". Priorité %d (%s), %s.", f.Priority, f.Level(), f.RelevanceLabel())
		if f.KEV {
			desc += " Exploitée en vrai (KEV)."
		}
		sev := cqSeverity(f, block[f])
		switch {
		case block[f]:
			desc += " Au-dessus du seuil."
		case ignored[f] != nil:
			desc += " Écartée : " + ignored[f].Reason + " (" + ignored[f].Source + ")."
			sev = cqInfo
		}
		sum := sha256.Sum256([]byte("argonis/v1|" + f.VulnID + "|" + f.Ecosystem + "|" + f.Package + "|" + loc))
		out = append(out, cqIssue{
			Type: "issue", CheckName: f.VulnID, Description: desc, Categories: []string{"Security"},
			Severity: sev, Fingerprint: hex.EncodeToString(sum[:16]),
			Location: cqLocation{Path: loc, Lines: cqLines{Begin: 1}},
		})
	}
	return out
}

// cqSeverity : bloquant, « critical » (« blocker » s'il est urgent) ; sinon selon le niveau de
// priorité, et « info » pour le bruit.
func cqSeverity(f *store.Finding, blocking bool) string {
	level := f.Level()
	switch {
	case blocking && level == store.PriorityUrgent:
		return cqBlocker
	case blocking:
		return cqCritical
	case f.Relevance != relevance.Relevant:
		return cqInfo
	}
	switch level {
	case store.PriorityUrgent:
		return cqCritical
	case store.PriorityHigh:
		return cqMajor
	case store.PriorityMedium:
		return cqMinor
	}
	return cqInfo
}
