package intel

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Failles d'un logiciel par son CPE (NVD), pour les serveurs qu'OSV ne connaît pas : installés
// depuis le dépôt de l'éditeur (MongoDB, PostgreSQL du PGDG, Redis de packages.redis.io) ou à
// la main (binaire dans /opt).
//
// La recherche porte sur le produit entier (virtualMatchString=cpe:2.3:a:éditeur:produit, sans
// version), puis chaque plage de versions est relue ici. La recherche avec la version, côté
// NIST, n'est pas fiable : sur de vraies réponses, elle rend des failles d'autres versions
// (7.0 exacte, 7.0.10, préversions) et en oublie la plupart (12 sur 15 pour Redis 7.0.11).

// CPEPage : nombre de failles par page. Le maximum du NIST est 2000 ; MySQL en a plus de 1300,
// et une page se décode d'un bloc : 500 bornent la mémoire d'une lecture.
const CPEPage = 500

// CPEVuln est une faille du NIST qui touche le produit, avec les plages de versions retenues.
type CPEVuln struct {
	CVSS

	Published time.Time
	Modified  time.Time
	Refs      []string
	Ranges    []CPERange
}

// CPERange : des versions touchées. Exact, ou une plage à au moins une borne.
type CPERange struct {
	Exact     string
	StartIncl string
	StartExcl string
	EndIncl   string
	EndExcl   string
}

// Match : la version est-elle dans la plage ? fixed : la première version corrigée quand la
// plage la donne (borne haute exclue), sinon "". Une version qui ne se compare pas (lettres,
// préversion) ne correspond jamais : mieux vaut une faille manquée qu'une faille inventée.
func (r CPERange) Match(version string) (ok bool, fixed string) {
	if r.Exact != "" {
		c, ok := CompareVersions(version, r.Exact)
		return ok && c == 0, ""
	}
	bounds := []struct {
		v    string
		pass func(int) bool
	}{
		{r.StartIncl, func(c int) bool { return c >= 0 }},
		{r.StartExcl, func(c int) bool { return c > 0 }},
		{r.EndIncl, func(c int) bool { return c <= 0 }},
		{r.EndExcl, func(c int) bool { return c < 0 }},
	}
	seen := false
	for _, b := range bounds {
		if b.v == "" {
			continue
		}
		c, ok := CompareVersions(version, b.v)
		if !ok || !b.pass(c) {
			return false, ""
		}
		seen = true
	}
	return seen, r.EndExcl
}

// CompareVersions compare deux versions numériques pointées (« 7.0.11 », « 15.4 ») ; les
// nombres manquants valent zéro (7.0 = 7.0.0). ok est faux dès qu'une partie n'est pas un
// nombre : les deux versions ne se comparent pas. À nombres égaux, deux marques de construction
// de la même distribution se comparent par leur révision (1.27.15+k3s1 < 1.27.15+k3s2) ; une
// seule marque, ou deux marques différentes, ne départagent pas, comme en semver.
func CompareVersions(a, b string) (c int, ok bool) {
	a, ra := splitBuild(a)
	b, rb := splitBuild(b)
	if c, ok = compareNums(a, b); !ok || c != 0 {
		return c, ok
	}
	return compareBuild(ra, rb), true
}

func compareNums(a, b string) (c int, ok bool) {
	pa, oka := numParts(a)
	pb, okb := numParts(b)
	if !oka || !okb {
		return 0, false
	}
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c, true
		}
	}
	return 0, true
}

// splitBuild : la version et sa marque de construction (« 1.24.17+k3s1 » → « 1.24.17 », « k3s1 »).
func splitBuild(v string) (version, build string) {
	if i := strings.IndexByte(v, '+'); i > 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

// compareBuild : deux révisions de la même distribution (« k3s1 », « k3s2 ») se comparent par
// leur numéro ; sinon elles ne départagent pas (0).
func compareBuild(x, y string) int {
	px, nx, okx := buildRev(x)
	py, ny, oky := buildRev(y)
	if !okx || !oky || px != py {
		return 0
	}
	return cmp.Compare(nx, ny)
}

// buildRev : « k3s2 » → « k3s », 2 ; ok faux sans numéro final ou sans préfixe.
func buildRev(s string) (prefix string, n int, ok bool) {
	i := strings.LastIndexFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	if i < 0 || i == len(s)-1 {
		return "", 0, false
	}
	n, err := strconv.Atoi(s[i+1:])
	return s[:i+1], n, err == nil
}

func numParts(v string) ([]int, bool) {
	if v == "" {
		return nil, false
	}
	parts := strings.Split(v, ".")
	out := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p[0] == '+' {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}

// Product renvoie les failles du NIST qui touchent un produit (« redis:redis »,
// « postgresql:postgresql »), page par page, au rythme permis par la clé.
func (n *NVD) Product(ctx context.Context, product string) ([]CPEVuln, error) {
	var out []CPEVuln
	for start := 0; ; {
		page, total, err := n.productPage(ctx, product, start)
		if err != nil {
			return nil, err
		}
		for _, v := range page.Vulnerabilities {
			if cv, ok := v.CVE.vuln(product); ok {
				out = append(out, cv)
			}
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= total {
			return out, nil
		}
	}
}

func (n *NVD) productPage(ctx context.Context, product string, start int) (*cpeDoc, int, error) {
	if err := n.wait(ctx); err != nil {
		return nil, 0, err
	}
	q := url.Values{}
	q.Set("virtualMatchString", "cpe:2.3:a:"+product)
	q.Set("resultsPerPage", strconv.Itoa(CPEPage))
	q.Set("startIndex", strconv.Itoa(start))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.URL+"?"+q.Encode()+"&noRejected", http.NoBody)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", n.UA)
	if n.Key != "" {
		req.Header.Set("apiKey", n.Key)
	}
	res, err := n.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("NVD %s : HTTP %d", product, res.StatusCode)
	}
	var doc cpeDoc
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(&doc); err != nil {
		return nil, 0, fmt.Errorf("NVD %s : %w", product, err)
	}
	return &doc, doc.TotalResults, nil
}

// cpeDoc : une page de réponse du NIST, réduite à ce qui sert.
type cpeDoc struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE cpeCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type cpeCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Operator string    `json:"operator"`
		Negate   bool      `json:"negate"`
		Nodes    []cpeNode `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type cpeNode struct {
	Operator string `json:"operator"`
	Negate   bool   `json:"negate"`
	CPEMatch []struct {
		Vulnerable            bool   `json:"vulnerable"`
		Criteria              string `json:"criteria"`
		VersionStartIncluding string `json:"versionStartIncluding"`
		VersionStartExcluding string `json:"versionStartExcluding"`
		VersionEndIncluding   string `json:"versionEndIncluding"`
		VersionEndExcluding   string `json:"versionEndExcluding"`
	} `json:"cpeMatch"`
}

// nvdTime : les dates du NIST, sans fuseau (UTC).
func nvdTime(s string) time.Time {
	t, err := time.Parse("2006-01-02T15:04:05.000", s)
	if err != nil {
		t, _ = time.Parse("2006-01-02T15:04:05", s)
	}
	return t
}

// vuln : la faille et ses plages de versions pour ce produit ; faux si aucune n'est retenue.
func (c *cpeCVE) vuln(product string) (CPEVuln, bool) {
	if c.VulnStatus == "Rejected" {
		return CPEVuln{}, false
	}
	ranges := c.ranges(product)
	if len(ranges) == 0 {
		return CPEVuln{}, false
	}
	out := CPEVuln{Published: nvdTime(c.Published), Modified: nvdTime(c.LastModified), Ranges: ranges}
	out.CVE = c.ID
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			out.Description = d.Value
			break
		}
	}
	for _, set := range [][]nvdMetric{c.Metrics.V40, c.Metrics.V31, c.Metrics.V30, c.Metrics.V2} {
		if len(set) > 0 {
			pick := primary(set)
			out.Score, out.Vector = pick.CVSSData.BaseScore, pick.CVSSData.Vector
			out.Severity = strings.ToUpper(cmp.Or(pick.CVSSData.BaseSeverity, pick.BaseSeverity))
			break
		}
	}
	for i, r := range c.References {
		if i == 20 {
			break
		}
		out.Refs = append(out.Refs, r.URL)
	}
	return out, true
}

// ranges : les plages de versions vulnérables de ce produit, toutes configurations confondues.
func (c *cpeCVE) ranges(product string) []CPERange {
	var out []CPERange
	for _, cf := range c.Configurations {
		if cf.Negate {
			continue
		}
		for i, n := range cf.Nodes {
			got := n.ranges(product)
			// « Sur telle plateforme » (opérateur AND) : seul le noyau Linux est une condition
			// remplie ici. Une distribution précise désigne un défaut de son paquet (le Lua de
			// Redis chez Debian), qui ne touche pas l'installation de l'éditeur ; Windows, macOS
			// ou un autre produit ne sont pas cette machine.
			if len(got) > 0 && (!strings.EqualFold(cf.Operator, "AND") || othersLinux(cf.Nodes, i)) {
				out = append(out, got...)
			}
		}
	}
	return out
}

// ranges : les plages de versions vulnérables de ce produit dans un nœud. Ne sont retenues
// que les versions publiées (pas de préversion « rc1 », pas de « - » qui désigne un paquet
// de distribution) et les plages à au moins une borne : « toutes les versions » sans borne
// est trop souvent une saisie approximative.
func (n *cpeNode) ranges(product string) []CPERange {
	if n.Negate {
		return nil
	}
	var out []CPERange
	for _, m := range n.CPEMatch {
		f := strings.Split(m.Criteria, ":")
		if !m.Vulnerable || len(f) < 7 || f[2] != "a" || f[3]+":"+f[4] != product {
			continue
		}
		version, update := f[5], f[6]
		switch {
		case version == "-" || (update != "*" && update != "-"):
			continue
		case version != "*":
			out = append(out, CPERange{Exact: unescapeCPE(version)})
		case m.VersionStartIncluding+m.VersionStartExcluding+m.VersionEndIncluding+m.VersionEndExcluding != "":
			// Les bornes sont échappées comme le reste du CPE (k3s : « 1.24.17\+k3s1 »).
			out = append(out, CPERange{
				StartIncl: unescapeCPE(m.VersionStartIncluding), StartExcl: unescapeCPE(m.VersionStartExcluding),
				EndIncl: unescapeCPE(m.VersionEndIncluding), EndExcl: unescapeCPE(m.VersionEndExcluding),
			})
		}
	}
	return out
}

// othersLinux : chaque autre nœud d'une configuration AND désigne le noyau Linux.
func othersLinux(nodes []cpeNode, self int) bool {
	for i, n := range nodes {
		if i == self {
			continue
		}
		linux := false
		for _, m := range n.CPEMatch {
			if strings.HasPrefix(m.Criteria, "cpe:2.3:o:linux:linux_kernel:") {
				linux = true
				break
			}
		}
		if !linux {
			return false
		}
	}
	return true
}

// unescapeCPE retire les échappements du format CPE 2.3 (« 1.0\-beta »).
func unescapeCPE(s string) string {
	return strings.ReplaceAll(s, `\`, "")
}

// Affects : la version est-elle touchée par l'une des plages ? fixed : la version qui corrige
// toutes les plages touchées, "" si l'une d'elles n'en donne pas (version exacte, borne haute
// incluse) : aucun correctif connu.
func Affects(ranges []CPERange, version string) (ok bool, fixed string) {
	unknown := false
	for _, r := range ranges {
		hit, f := r.Match(version)
		if !hit {
			continue
		}
		ok = true
		if f == "" {
			unknown = true
		} else if c, _ := CompareVersions(f, fixed); fixed == "" || c > 0 {
			fixed = f
		}
	}
	if unknown {
		fixed = ""
	}
	return ok, fixed
}
