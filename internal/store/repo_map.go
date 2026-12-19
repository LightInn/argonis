package store

import (
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// MetaRepoMap : les règles de rattachement effectives, publiées par le collecteur pour le
// dashboard (autre processus, sans accès aux réglages ni à l'environnement du collecteur).
const MetaRepoMap = "repo_map"

// RepoMapRule rattache les fichiers d'un dépôt (sous un préfixe) aux cibles dont l'identifiant,
// le nom ou le nœud satisfait le motif (« * » = n'importe quoi). Écrite « dépôt:préfixe=motif ».
type RepoMapRule struct{ Repo, Prefix, TargetGlob string }

// ParseRepoMap lit une règle par ligne ; les lignes mal formées et les commentaires sont ignorés
// (les réglages les refusent déjà à la saisie).
func ParseRepoMap(s string) []RepoMapRule {
	var out []RepoMapRule
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ';' }) {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		left, glob, ok := strings.Cut(l, "=")
		repo, prefix, ok2 := strings.Cut(left, ":")
		repo, prefix, glob = strings.TrimSpace(repo), strings.TrimSpace(prefix), strings.TrimSpace(glob)
		if !ok || !ok2 || repo == "" || glob == "" {
			continue
		}
		out = append(out, RepoMapRule{Repo: repo, Prefix: prefix, TargetGlob: glob})
	}
	return out
}

func (r RepoMapRule) covers(b Bump) bool {
	return r.Repo == b.Scope && strings.HasPrefix(b.File, r.Prefix)
}

func (r RepoMapRule) matches(f *Finding) bool {
	for _, v := range []string{f.TargetID, f.TargetName, f.CoolifyName, f.Node} {
		if v != "" && wildMatch(strings.ToLower(r.TargetGlob), strings.ToLower(v)) {
			return true
		}
	}
	return false
}

// wildMatch : motif avec « * » seulement.
func wildMatch(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// declaredFor choisit, parmi les déclarations d'une image ou d'un chart dans les dépôts, celles
// qui concernent cette cible. Dans l'ordre : le HelmRelease Flux qui la déploie, les règles de
// l'utilisateur, le nom du cluster dans le chemin du fichier. S'il reste plusieurs candidates
// on les garde toutes et on le dit (ambiguous) : mieux vaut montrer deux lignes que la mauvaise.
func declaredFor(f *Finding, cands []Bump, rules []RepoMapRule) (matched []Bump, ambiguous bool) {
	if len(cands) == 0 {
		return nil, false
	}
	d := f.Deploy
	// Une cible docker compose, Coolify ou docker seul n'est pas déployée par un dépôt GitOps de
	// ce genre : jamais de PR d'un cluster présentée pour elle.
	if d != nil && (d.Manager == report.ManagerCompose || d.Manager == report.ManagerDocker) {
		return nil, false
	}
	if d != nil && d.Manager == report.ManagerFluxHelm && d.Release != "" {
		cands = byRelease(cands, d)
	}
	if len(cands) > 0 && len(rules) > 0 {
		cands = byRules(cands, rules, f)
	}
	if len(cands) > 1 {
		cands = byClusterPath(cands, f.Node)
	}
	return cands, len(cands) > 1
}

// byRelease (Flux) : les déclarations de la release (nom et espace de noms) ; à défaut,
// celles qui n'appartiennent à aucune. Une déclaration d'une autre release est écartée.
func byRelease(cands []Bump, d *report.Deploy) []Bump {
	var exact, unowned []Bump
	for _, b := range cands {
		switch {
		case b.Owner == d.Release && (d.Namespace == "" || b.Namespace == "" || b.Namespace == d.Namespace):
			exact = append(exact, b)
		case b.Owner == "":
			unowned = append(unowned, b)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return unowned
}

// byRules : une règle qui désigne cette cible la réserve ; une règle qui couvre le fichier
// sans désigner la cible l'en exclut.
func byRules(cands []Bump, rules []RepoMapRule, f *Finding) []Bump {
	var claimed, rest []Bump
	for _, b := range cands {
		covered, hit := ruleHit(b, rules, f)
		switch {
		case hit:
			claimed = append(claimed, b)
		case !covered:
			rest = append(rest, b)
		}
	}
	if len(claimed) > 0 {
		return claimed
	}
	return rest
}

// ruleHit : une règle couvre-t-elle la déclaration (covered), et l'une d'elles désigne-t-elle
// la cible (hit) ?
func ruleHit(b Bump, rules []RepoMapRule, f *Finding) (covered, hit bool) {
	for _, r := range rules {
		if r.covers(b) {
			covered = true
			hit = hit || r.matches(f)
		}
	}
	return covered, hit
}

// byClusterPath : les déclarations dont le chemin porte le nom du cluster
// (« infra.tooling.vm » → tooling) ; toutes si aucune ne le porte.
func byClusterPath(cands []Bump, node string) []Bump {
	parts := strings.Split(strings.ToLower(node), ".")
	var m []Bump
	for _, b := range cands {
		if pathNames(b, parts) {
			m = append(m, b)
		}
	}
	if len(m) > 0 {
		return m
	}
	return cands
}

// pathNames dit si un segment du chemin de la déclaration (hors sa portée) est l'un des noms.
func pathNames(b Bump, parts []string) bool {
	for _, seg := range strings.Split(strings.ToLower(b.File), "/") {
		if seg != "" && !strings.EqualFold(seg, b.Scope) && contains(parts, seg) {
			return true
		}
	}
	return false
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
