package store

import (
	"context"
	"database/sql"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Exploitation héritée d'un alias (issue 50). KEV et EPSS parlent d'une CVE, donc d'un produit. Un
// avis d'un autre écosystème peut porter la même CVE en alias sans décrire ce produit : l'avis Go
// d'une réimplémentation de Brotli partageait la CVE du décodeur C de Google, et passait pour
// « exploitée en vrai ». L'exploitation ne se transmet alors pas, ni le score du NIST ; le constat dit d'où elle venait.
//
// Le doute joue dans l'autre sens pour un paquet de distribution (son avis suit la CVE de
// l'amont), pour un paquet qui embarque le produit (l'avis le nomme) et pour un avis noté par
// lui-même : l'exploitation est gardée.

// aliasEPSS : à partir de ce score EPSS, l'héritage change la pertinence ou la priorité.
const aliasEPSS = 0.1

// exploitHit : ce que KEV et EPSS disent d'une CVE.
type exploitHit struct {
	cve                   string
	ransom                sql.NullInt64 // valide : dans le catalogue KEV
	epss                  sql.NullFloat64
	vendor, product, name string
}

// aliasOnly : la fiche n'est pas celle d'une CVE (GO-…, GHSA-…) : elle ne la porte qu'en alias.
func (v *vulnRow) aliasOnly() bool { return !strings.Contains(v.id, "CVE-") && !groupedAdvisory(v.id) }

// aliasInfo : ce qu'on sait d'une fiche dont l'exploitation vient d'un alias.
type aliasInfo struct {
	hits     []exploitHit
	packages []PkgKey
	details  string
}

// settleAliases décide, fiche par fiche, si l'exploitation de ses alias vaut pour elle.
func (s *Store) settleAliases(ctx context.Context, vulns map[string]*vulnRow, pending map[string]*aliasInfo) error {
	if len(pending) == 0 {
		return nil
	}
	nist, err := s.readAliases(ctx, pending)
	if err != nil {
		return err
	}
	for id, p := range pending {
		v := vulns[id]
		for _, h := range p.hits {
			if p.foreign(v, h, nist[h.cve]) {
				v.inherited = h.cve
			} else {
				v.exploitation(h.ransom, h.epss)
			}
		}
		if v.kev {
			v.inherited = "" // une autre CVE de l'avis le vise bien
		}
	}
	return nil
}

// readAliases lit les paquets et les détails des avis à juger, et rend la description du NIST de
// leurs CVE.
func (s *Store) readAliases(ctx context.Context, pending map[string]*aliasInfo) (map[string]string, error) {
	ids, cves := make([]any, 0, len(pending)), make([]any, 0, len(pending))
	for id, p := range pending {
		ids = append(ids, id)
		for _, h := range p.hits {
			if !slices.Contains(cves, any(h.cve)) {
				cves = append(cves, h.cve)
			}
		}
	}
	if err := s.eachIn(ctx, `SELECT vuln_id, ecosystem, name FROM package_vulns WHERE vuln_id IN `, ids, func(r *sql.Rows) error {
		var id string
		var k PkgKey
		err := r.Scan(&id, &k.Ecosystem, &k.Name)
		if p := pending[id]; err == nil && !slices.Contains(p.packages, k) {
			p.packages = append(p.packages, k)
		}
		return err
	}); err != nil {
		return nil, err
	}
	// Le texte d'un avis ne sert qu'à juger un paquet qui n'est pas d'une distribution.
	ids = slices.DeleteFunc(ids, func(id any) bool {
		k, ok := id.(string)
		return !ok || !pending[k].judged()
	})
	details, err := s.pairs(ctx, `SELECT id, substr(details, 1, 4000) FROM vulns WHERE id IN `, ids)
	if err != nil {
		return nil, err
	}
	for id, p := range pending {
		p.details = details[id]
	}
	return s.pairs(ctx, `SELECT cve, description FROM nvd WHERE cve IN `, cves)
}

// pairs lit une clé et un texte par ligne.
func (s *Store) pairs(ctx context.Context, q string, ids []any) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	err := s.eachIn(ctx, q, ids, func(r *sql.Rows) error {
		var k, v string
		err := r.Scan(&k, &v)
		out[k] = v
		return err
	})
	return out, err
}

// eachIn lit les lignes dont une colonne est parmi ids, par paquets de 500 ; q finit par « IN ».
func (s *Store) eachIn(ctx context.Context, q string, ids []any, row func(*sql.Rows) error) error {
	for chunk := range slices.Chunk(ids, 500) {
		if err := s.each(ctx, q+"(?"+strings.Repeat(",?", len(chunk)-1)+")", row, chunk...); err != nil {
			return err
		}
	}
	return nil
}

// judged : l'avis a des paquets, et aucun dont l'exploitation est gardée d'office.
func (p *aliasInfo) judged() bool {
	return len(p.packages) > 0 && !slices.ContainsFunc(p.packages, followsUpstream)
}

// followsUpstream : l'avis d'un paquet de distribution suit la CVE de l'amont.
func followsUpstream(k PkgKey) bool {
	return osEcosystem(k.Ecosystem) || k.Ecosystem == "" || k.Ecosystem == "Bitnami"
}

// foreign : la CVE vise un autre projet que tous les paquets de l'avis.
func (p *aliasInfo) foreign(v *vulnRow, h exploitHit, nist string) bool {
	if !p.judged() {
		return false
	}
	text := prose(v.summary + " " + p.details)
	own := v.score > 0 // l'avis est noté par lui-même
	return !slices.ContainsFunc(p.packages, func(k PkgKey) bool { return !foreignPackage(k, h, text, nist, own) })
}

// foreignPackage : rien ne relie ce paquet au produit que vise la CVE, ou tout dit que c'en est une
// autre implémentation.
func foreignPackage(k PkgKey, h exploitHit, text, nist string, own bool) bool {
	if followsUpstream(k) {
		return false
	}
	owner, repo := codeHost(k.Name)
	if owner != "" {
		if named := namesRepo(owner, repo, nist); named != 0 {
			return named < 0
		}
	}
	segs := words(k.Name)
	vendor, product := words(h.vendor), words(h.product)
	switch {
	case slices.Contains(vendor, "ietf"):
		return false // la faille d'un protocole (HTTP/2) touche toutes ses implémentations
	case len(vendor)+len(product) == 0:
		// Catalogue d'avant ces champs, ou EPSS seul : le nom de l'entrée et la description du NIST.
		known := append(words(h.name), words(nist)...)
		return !own && len(known) > 0 && !related(segs, known)
	case byVendor(segs, owner, text, h.vendor):
		return false
	case owner != "" && !own:
		return true // même nom de logiciel ou non, un autre auteur, et l'avis ne cite pas l'éditeur
	}
	return !own && !related(segs, product) && !mentions(text, product)
}

// byVendor : l'avis cite l'éditeur, ou le nom du paquet le porte.
func byVendor(segs []string, owner, text, vendor string) bool {
	ws := words(vendor)
	return mentions(text, ws) || related(segs, ws) || related([]string{squash(owner)}, []string{squash(vendor)})
}

// codeHost : l'auteur et le dépôt d'un module nommé par son hébergement (github.com/auteur/dépôt).
func codeHost(name string) (owner, repo string) {
	parts := strings.Split(strings.ToLower(name), "/")
	if len(parts) < 3 {
		return "", ""
	}
	switch parts[0] {
	case "github.com", "gitlab.com", "bitbucket.org", "codeberg.org":
		return parts[1], parts[2]
	}
	return "", ""
}

var slugRe = regexp.MustCompile(`[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*`)

// namesRepo : la description de la CVE nomme le dépôt du paquet (1), seulement celui du même nom
// d'un autre auteur (google/brotli : -1), ou aucun des deux (0).
func namesRepo(owner, repo, desc string) int {
	found := 0
	for _, s := range slugRe.FindAllString(strings.ToLower(desc), -1) {
		o, r, _ := strings.Cut(strings.TrimRight(s, ".-"), "/")
		if r != repo {
			continue
		}
		if o == owner {
			return 1
		}
		found = -1
	}
	return found
}

// genericWords : des mots d'un nom de produit ou de paquet qui ne désignent personne.
var genericWords = map[string]bool{
	"multiple": true, "products": true, "product": true, "software": true, "server": true, "project": true, "foundation": true,
	"inc": true, "corporation": true, "corp": true, "labs": true, "the": true, "and": true, "for": true, "library": true,
	"framework": true, "open": true, "source": true, "github": true, "gitlab": true, "com": true, "org": true, "net": true, "www": true,
	"vulnerability": true, "remote": true, "code": true, "execution": true, "buffer": true, "overflow": true, "with": true, "from": true,
	"that": true, "this": true, "via": true, "allows": true, "attacker": true, "attackers": true, "version": true, "versions": true,
	"prior": true, "before": true, "core": true, "web": true, "data": true, "http": true, "https": true, "memory": true, "heap": true,
}

func notWord(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }

// words : les mots d'un nom qui désignent quelque chose, en minuscules, sans doublon.
func words(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.ToLower(s), notWord) {
		if len(w) >= 3 && !genericWords[w] && !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out
}

// squash : un nom sans séparateurs (« Open Container Initiative » → « opencontainerinitiative »).
func squash(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

// related : un mot de a et un de b sont les mêmes, ou l'un contient l'autre (log4j, log4j2).
func related(a, b []string) bool {
	return slices.ContainsFunc(a, func(x string) bool {
		return slices.ContainsFunc(b, func(y string) bool {
			return x != "" && x == y || len(y) >= 4 && strings.Contains(x, y) || len(x) >= 4 && strings.Contains(y, x)
		})
	})
}

// prose : le texte sans ses chemins ni ses adresses : un lien vers github.com/google/… ne dit pas
// que le paquet vient de Google.
func prose(s string) string {
	var b strings.Builder
	for w := range strings.FieldsSeq(strings.ToLower(s)) {
		if !strings.Contains(w, "/") {
			b.WriteString(w)
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// mentions : le texte (prose, en minuscules) cite l'un de ces mots (rendus par words).
func mentions(text string, ws []string) bool {
	if len(ws) == 0 {
		return false
	}
	for w := range strings.FieldsFuncSeq(text, notWord) {
		if slices.Contains(ws, w) {
			return true
		}
	}
	return false
}
