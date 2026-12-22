package store

import (
	"context"
	"regexp"
	"slices"
	"strings"
)

// Avis groupés des distributions (issue 52). OSV publie une même faille d'Ubuntu ou de Debian
// jusqu'à trois fois : par CVE (UBUNTU-CVE-…), dans l'avis qui annonce la mise à jour (USN-…, DSA-…)
// et, pour le noyau, dans la notice du correctif à chaud (LSN-…). Pour un même paquet :
//
//   - un avis dont toutes les CVE sont déjà là n'ajoute aucun constat : il devient une référence de
//     ces CVE (FindingVuln.Refs), et leur donne la version corrigée s'il est seul à la connaître ;
//   - un avis qui en porte d'autres garde un constat, pour celles-là seulement ;
//   - une notice LSN ne compte jamais comme une faille de plus : ce qu'elle a en propre reste
//     visible parmi le bruit, avec sa raison.

// groupedPrefixes : les identifiants des avis qui regroupent des CVE.
var groupedPrefixes = []string{"USN-", livePrefix, "DSA-", "DLA-", "ELA-"}

// livePrefix : les notices du correctif à chaud du noyau d'Ubuntu (Livepatch).
const livePrefix = "LSN-"

func groupedAdvisory(id string) bool {
	return slices.ContainsFunc(groupedPrefixes, func(p string) bool { return strings.HasPrefix(id, p) })
}

func liveNotice(id string) bool { return strings.HasPrefix(id, livePrefix) }

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// foldKey : un avis replié sur les CVE du même paquet.
type foldKey struct{ eco, pkg, vuln string }

// foldAdvisories replie les avis groupés de chaque paquet et retient lesquels : l'historique ne
// prend pas leur repli pour une correction.
func (in *snapInputs) foldAdvisories() {
	in.folded = map[foldKey]bool{}
	for k, rows := range in.pvs {
		if osEcosystem(k.Ecosystem) && slices.ContainsFunc(rows, func(p pvRow) bool { return groupedAdvisory(p.vuln) }) {
			in.pvs[k] = in.foldPackage(k, rows)
		}
	}
	for _, v := range in.vulns {
		slices.Sort(v.refs)
	}
}

func (in *snapInputs) foldPackage(k PkgKey, rows []pvRow) []pvRow {
	kept := make([]pvRow, 0, len(rows))
	at := map[string]int{} // CVE → sa ligne dans kept
	for _, p := range rows {
		if groupedAdvisory(p.vuln) {
			continue
		}
		if cve := cveRe.FindString(p.vuln); cve != "" {
			at[cve] = len(kept)
		}
		kept = append(kept, p)
	}
	for _, p := range rows {
		v := in.vulns[p.vuln]
		if !groupedAdvisory(p.vuln) {
			continue
		}
		if v == nil || len(v.cves) == 0 {
			kept = append(kept, p)
			continue
		}
		rest := in.foldInto(kept, at, p, v)
		switch len(rest) {
		case 0:
			in.folded[foldKey{k.Ecosystem, k.Name, p.vuln}] = true
			continue
		case len(v.cves):
		default:
			p.vuln = in.partOf(v, rest)
		}
		kept = append(kept, p)
	}
	return kept
}

// foldInto fait de l'avis p une référence des CVE déjà présentes et rend celles qui ne le sont pas.
func (in *snapInputs) foldInto(kept []pvRow, at map[string]int, p pvRow, v *vulnRow) (rest []string) {
	for _, cve := range v.cves {
		i, ok := at[cve]
		if !ok {
			rest = append(rest, cve)
			continue
		}
		own := &kept[i]
		if own.fixed == "" && !liveNotice(v.id) {
			own.fixed = p.fixed
		}
		if x := in.vulns[own.vuln]; x != nil && !slices.Contains(x.refs, v.id) {
			x.refs = append(x.refs, v.id)
		}
	}
	return rest
}

// partOf : la fiche de l'avis réduite aux CVE rest, avec leur seule exploitation ; rend sa clé dans
// in.vulns (la fiche garde l'identifiant de l'avis).
func (in *snapInputs) partOf(v *vulnRow, rest []string) string {
	key := v.id + "\x00" + strings.Join(rest, ",")
	if in.vulns[key] != nil {
		return key
	}
	part := *v
	part.cves, part.view = rest, nil
	part.kev, part.ransomware, part.epss, part.epssKnown = false, false, 0, false
	for _, h := range v.hits {
		if slices.Contains(rest, h.cve) {
			part.exploitation(h.ransom, h.epss)
		}
	}
	in.vulns[key] = &part
	return key
}

// AdvisoryCVEs : les constats qui citent cet avis (USN-…, LSN-…) en référence, une faille par entrée,
// dans l'ordre d'affichage : la fiche d'un avis replié y renvoie.
func (s *Store) AdvisoryCVEs(ctx context.Context, advisory string) ([]string, error) {
	if !groupedAdvisory(advisory) {
		return nil, nil
	}
	fs, err := s.FindingRefs(ctx, FindingFilter{All: true})
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, f := range fs {
		if !seen[f.VulnID] && slices.Contains(f.Refs, advisory) {
			seen[f.VulnID] = true
			out = append(out, f.VulnID)
		}
	}
	return out, nil
}
