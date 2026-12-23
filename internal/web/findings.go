package web

import (
	"hash/maphash"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

// findingGroup : une ligne de la liste des failles. La même faille, sur le même paquet à
// la même version, se répète d'une cible à l'autre (une image déployée dix fois) : elle
// tient en une ligne, et ses cibles se lisent au dépliage.
//
// Une famille (Family non vide) replie plusieurs de ces lignes : les failles du même paquet, à
// la même version. Members y tient alors le premier constat de chaque faille, Rows leur nombre.
type findingGroup struct {
	First   store.Finding   // le constat le plus prioritaire du groupe
	Members []store.Finding // les constats montrés au dépliage, dans l'ordre de la liste
	Count   int             // constats du groupe, montrés ou non
	New     bool            // au moins un constat est apparu depuis moins de 24 h
	Tracked int             // constats suivis (statut autre qu'ouvert)

	Family  string   // famille repliée : familyKernel, familyPackage ; "" pour une seule faille
	Rows    int      // famille : failles distinctes repliées
	Fixable int      // famille : failles distinctes dont une version corrigée est publiée
	Targets []string // famille : cibles touchées (noms affichés, sans doublon)
}

// More : les cibles du groupe en plus de la première.
func (g findingGroup) More() int { return g.Count - 1 }

// Hidden : les constats du groupe que le dépliage ne montre pas (la fiche faille les a tous) ;
// pour une famille, les failles qu'il ne montre pas.
func (g findingGroup) Hidden() int {
	if g.Family != "" {
		return g.Rows - len(g.Members)
	}
	return g.Count - len(g.Members)
}

// focusDays : « nouvelles » veut dire apparues depuis une semaine.
const focusDays = 7

// Familles repliées dans la liste des failles (findingGroup.Family).
const (
	// familyKernel : les failles du noyau d'une machine, hors failles exploitées en vrai, qui
	// restent des lignes à part. Le geste qui les traite est sur la page À faire.
	familyKernel = "kernel"
	// familyPackage : les failles sans correctif publié d'un même paquet (paquet source pour
	// les paquets système), à la même version : des dizaines d'avis sur une bibliothèque que
	// la distribution ne corrige pas. Rien à faire avant une version corrigée.
	familyPackage = "package"
)

// familyMin : failles distinctes à partir desquelles une famille se replie. En dessous, les
// failles d'un paquet se lisent une à une.
var familyMin = map[string]int{familyKernel: 2, familyPackage: 10}

// shownFamily : failles montrées au dépliage d'une famille ; au-delà, un lien vers la liste
// filtrée sur le paquet.
const shownFamily = 20

// familyOf : la famille où se replie la ligne dont x est le premier constat ("" : aucune).
func familyOf(x *store.Finding) string {
	if x.KEV {
		return ""
	}
	if store.IsKernelFinding(x) {
		return familyKernel
	}
	if x.Fixed == "" {
		return familyPackage
	}
	return ""
}

// familyView : une famille et ce que sa ligne doit savoir de la liste (gabarit familyrow).
type familyView struct {
	Group      findingGroup
	HideTarget bool   // fiche d'une cible : la cible est déjà dans le titre
	Unfold     string // la liste dépliée, où se lisent toutes les failles de la famille
}

// familyRow : la vue d'une famille ; target est la cible de la fiche ("" : liste des failles).
func familyRow(g findingGroup, target string) familyView {
	v := familyView{Group: g, HideTarget: target != ""}
	if target != "" {
		v.Unfold = "/targets/" + url.PathEscape(target) + "?fold=0"
	} else {
		v.Unfold = "/failles?" + url.Values{"q": {g.First.Package}, "fold": {"0"}}.Encode()
	}
	return v
}

// addFamily range un constat dans une famille ; row : c'est le premier constat de sa faille.
func addFamily(g *findingGroup, x *store.Finding, row bool, now time.Time) {
	if g.Count == 0 {
		g.First = *x
	}
	g.Count++
	if row {
		g.Rows++
		if x.Fixed != "" {
			g.Fixable++
		}
		if len(g.Members) < shownFamily {
			g.Members = append(g.Members, *x)
		}
	}
	g.New = g.New || isNew(x.FirstSeen, now)
	if x.Status != "" && x.Status != store.StatusOpen {
		g.Tracked++
	}
	name := x.TargetName
	if x.CoolifyName != "" {
		name = x.CoolifyName
	}
	if !slices.Contains(g.Targets, name) {
		g.Targets = append(g.Targets, name)
	}
}

// shownMembers : cibles montrées au dépliage d'une ligne de la liste. Au-delà, la ligne
// renvoie à la fiche de la faille : une image déployée cent fois ne déroule pas cent suivis.
const shownMembers = 5

// addTo range un constat dans sa ligne (fonction : les méthodes de la ligne, lues par les
// gabarits, prennent une valeur).
func addTo(g *findingGroup, x *store.Finding, now time.Time, limit int) {
	if g.Count == 0 {
		g.First = *x
	}
	g.Count++
	if limit <= 0 || len(g.Members) < limit {
		g.Members = append(g.Members, *x)
	}
	g.New = g.New || isNew(x.FirstSeen, now)
	if x.Status != "" && x.Status != store.StatusOpen {
		g.Tracked++
	}
}

// rowPage : une page de la liste des failles.
type rowPage struct {
	Findings []store.Finding // vue du bruit : les constats, que le gabarit range par paquet
	Groups   []findingGroup  // les lignes
	Total    int             // failles en tout (une par faille, paquet et version), toutes pages comprises
	Lines    int             // lignes en tout : une famille repliée compte pour une
	More     string          // adresse de la page suivante ("" : c'est la dernière)
	Sev      sevCounts       // les failles de la liste par gravité, toutes pages comprises
}

// findingRows lit une page de la liste des failles. Hors de la vue du bruit, la page se compte
// en lignes regroupées, pas en constats : une faille présente sur vingt cibles tient en une
// ligne, et ne revient pas à la page suivante ; une famille (le noyau d'une machine) aussi.
// Les règles et le tri de l'adresse (f, tri) s'ajoutent au filtre du store.
func (s *Server) findingRows(r *http.Request, f store.FindingFilter, q url.Values) (rowPage, error) {
	now := time.Now()
	schema := findingSchema(nil, now)
	match := schema.Matcher(schema.Parse(q))
	ctx := r.Context()
	each := func(fn func(*store.Finding)) error {
		return s.Store.EachFinding(ctx, f, func(x *store.Finding) {
			if match == nil || match(x) {
				fn(x)
			}
		})
	}
	if isNoiseView(f.Relevance) {
		return s.noiseRows(r, f, q, match, each)
	}
	want, off := f.Limit, f.Offset
	g := newRowGrouper(off, want, now)
	g.fold = q.Get("fold") != "0"
	g.sort = sorter(schema, q)
	if err := each(g.count); err != nil {
		return rowPage{}, err
	}
	g.start()
	if err := each(g.add); err != nil {
		return rowPage{}, err
	}
	p := g.out
	if off+want < p.Lines {
		next := url.Values{}
		for k, v := range q {
			next[k] = v
		}
		next.Set("offset", strconv.Itoa(off+want))
		next.Set("rows", "1")
		p.More = "/findings?" + next.Encode()
	}
	return p, nil
}

// noiseRows : la vue du bruit liste les constats, que le gabarit range par paquet.
func (s *Server) noiseRows(r *http.Request, f store.FindingFilter, q url.Values, match func(*store.Finding) bool, each func(func(*store.Finding)) error) (rowPage, error) {
	if match == nil {
		fs, more, err := s.findingsPage(r, f, q)
		return rowPage{Findings: fs, More: more}, err
	}
	var out []store.Finding
	err := each(func(x *store.Finding) {
		if len(out) < f.Limit {
			out = append(out, *x)
		}
	})
	return rowPage{Findings: out}, err
}

var groupSeed = maphash.MakeSeed()

// rowGrouper forme, en deux passages sur des constats triés par priorité, les lignes [lo, hi)
// de la liste : le premier compte les failles de chaque famille candidate (count), le second
// forme les lignes (add). Une ligne prend le rang de son constat le plus prioritaire ; une
// faille prend la famille de son premier constat. Les clés sont des empreintes de 64 bits :
// huit octets par faille vue, sans recopier de chaîne.
type rowGrouper struct {
	lo, hi int
	fold   bool // replier les familles
	now    time.Time
	h      maphash.Hash
	seen   map[uint64]struct{} // toutes les failles vues
	page   map[uint64]int      // les failles montrées seules sur la page, et leur rang dans la page
	fams   map[uint64]famState
	out    rowPage

	// Tri autre que la priorité : le premier passage relève les lignes, le second les place à
	// leur rang (sort nil : dans l'ordre où elles arrivent).
	sort  *rowSorter
	seeds []lineSeed
	ranks map[uint64]int
}

// famState : une famille candidate, ses failles distinctes (premier passage) puis sa ligne.
type famState struct {
	fam  string
	rows int
	line int // 0 : pas encore rencontrée au second passage ; -1 : sur une autre page ; sinon rang + 1
}

func newRowGrouper(off, n int, now time.Time) *rowGrouper {
	off = max(off, 0)
	n = max(n, 0)
	g := &rowGrouper{
		lo: off, hi: off + n, now: now, fold: true,
		seen: make(map[uint64]struct{}, 1024), page: make(map[uint64]int, n), fams: make(map[uint64]famState),
	}
	g.h.SetSeed(groupSeed)
	return g
}

// rowKey : l'empreinte de la faille (faille, paquet, version) d'un constat.
func (g *rowGrouper) rowKey(x *store.Finding) uint64 {
	g.h.Reset()
	_, _ = g.h.WriteString(x.VulnID)
	_ = g.h.WriteByte(0)
	return g.pkgKey(x)
}

// familyKey : l'empreinte de la famille fam du paquet d'un constat.
func (g *rowGrouper) familyKey(x *store.Finding, fam string) uint64 {
	g.h.Reset()
	_, _ = g.h.WriteString(fam)
	_ = g.h.WriteByte(1)
	return g.pkgKey(x)
}

func (g *rowGrouper) pkgKey(x *store.Finding) uint64 {
	_, _ = g.h.WriteString(x.Ecosystem)
	_ = g.h.WriteByte(0)
	_, _ = g.h.WriteString(x.Package)
	_ = g.h.WriteByte(0)
	_, _ = g.h.WriteString(x.Version)
	return g.h.Sum64()
}

// count : premier passage. Il compte les failles de chaque famille candidate et de chaque
// gravité.
func (g *rowGrouper) count(x *store.Finding) {
	k := g.rowKey(x)
	if _, seen := g.seen[k]; seen {
		return
	}
	g.seen[k] = struct{}{}
	if i := osv.SeverityRank(x.Severity); i < len(g.out.Sev) {
		g.out.Sev[i]++
	}
	var fk uint64
	if fam := familyOf(x); fam != "" && g.fold {
		fk = g.familyKey(x, fam)
		st := g.fams[fk]
		st.fam = fam
		st.rows++
		g.fams[fk] = st
	}
	if g.sort != nil {
		g.seeds = append(g.seeds, lineSeed{row: k, family: fk, key: g.sort.field.Value(x)})
	}
}

// start : entre les deux passages, ne garde que les familles assez nombreuses pour se replier,
// et place les lignes quand un tri est demandé.
func (g *rowGrouper) start() {
	clear(g.seen)
	for k, st := range g.fams {
		if st.rows < familyMin[st.fam] {
			delete(g.fams, k)
		}
	}
	if g.sort != nil {
		g.ranks = g.sort.rankLines(g.seeds, g.fams)
		g.seeds = nil
		g.out.Lines = len(g.ranks)
		g.out.Groups = make([]findingGroup, max(min(g.hi, len(g.ranks))-g.lo, 0))
	}
}

// family : la famille repliée où tombe la faille dont x est le premier constat.
func (g *rowGrouper) family(x *store.Finding) (uint64, bool) {
	fam := familyOf(x)
	if fam == "" || !g.fold {
		return 0, false
	}
	k := g.familyKey(x, fam)
	_, ok := g.fams[k]
	return k, ok
}

// add : second passage.
func (g *rowGrouper) add(x *store.Finding) {
	k := g.rowKey(x)
	if i, ok := g.page[k]; ok {
		addTo(&g.out.Groups[i], x, g.now, shownMembers)
		return
	}
	_, seen := g.seen[k]
	if !seen {
		g.seen[k] = struct{}{}
		g.out.Total++
	}
	if fk, folded := g.family(x); folded {
		g.addFolded(x, fk, !seen)
		return
	}
	if seen {
		return // une faille d'une autre page
	}
	i := g.line(k)
	if i < 0 {
		return
	}
	g.page[k] = i
	addTo(&g.out.Groups[i], x, g.now, shownMembers)
}

// addFolded range un constat dans sa famille ; row : c'est le premier constat de sa faille.
func (g *rowGrouper) addFolded(x *store.Finding, fk uint64, row bool) {
	st := g.fams[fk]
	switch {
	case st.line < 0:
		return // famille d'une autre page
	case st.line == 0:
		if !row {
			return // le premier constat de sa faille n'était pas de la famille
		}
		st.line = -1
		if i := g.line(fk); i >= 0 {
			st.line = i + 1
			g.out.Groups[i].Family = st.fam
		}
		g.fams[fk] = st
		if st.line < 0 {
			return
		}
	}
	addFamily(&g.out.Groups[st.line-1], x, row, g.now)
}

// line donne à la ligne de clé k, rencontrée pour la première fois, sa place dans la page
// (-1 : elle est sur une autre page).
func (g *rowGrouper) line(k uint64) int {
	if g.sort != nil {
		if id, ok := g.ranks[k]; ok && id >= g.lo && id < g.hi {
			return id - g.lo
		}
		return -1
	}
	id := g.out.Lines
	g.out.Lines++
	if id < g.lo || id >= g.hi {
		return -1
	}
	g.out.Groups = append(g.out.Groups, findingGroup{})
	return len(g.out.Groups) - 1
}

// groupRefs : rowGrouper sur une tranche (tests).
func groupRefs(refs []*store.Finding, off, n int, now time.Time) rowPage {
	g := newRowGrouper(off, n, now)
	for _, x := range refs {
		g.count(x)
	}
	g.start()
	for _, x := range refs {
		g.add(x)
	}
	return g.out
}

// findingGroups range des constats déjà lus en lignes (fiche d'une faille).
func findingGroups(fs []store.Finding, now time.Time) []findingGroup {
	out := make([]findingGroup, 0, len(fs))
	idx := make(map[findingKey]int, len(fs))
	for i := range fs {
		x := &fs[i]
		k := findingKey{x.VulnID, x.Ecosystem, x.Package, x.Version}
		j, ok := idx[k]
		if !ok {
			j = len(out)
			idx[k] = j
			out = append(out, findingGroup{})
		}
		addTo(&out[j], x, now, 0)
	}
	return out
}

type findingKey struct{ vuln, eco, pkg, version string }

// isNew : apparu depuis moins de 24 h.
func isNew(t, now time.Time) bool { return !t.IsZero() && now.Sub(t) < 24*time.Hour }

// fixedOf résume le correctif d'une faille sur ses constats : la version corrigée quand
// tous les paquets touchés en ont une et que c'est la même, sinon "" ; et combien de
// paquets touchés (nom et version) ont un correctif, sur combien.
func fixedOf(found []store.Finding) (fixed string, withFix, pkgs int) {
	type pv struct{ eco, pkg, version string }
	seen := make(map[pv]bool, len(found))
	same := true
	for i := range found {
		x := &found[i]
		k := pv{x.Ecosystem, x.Package, x.Version}
		if seen[k] {
			continue
		}
		seen[k] = true
		pkgs++
		if x.Fixed == "" {
			continue
		}
		withFix++
		if fixed == "" {
			fixed = x.Fixed
		} else if fixed != x.Fixed {
			same = false
		}
	}
	if withFix < pkgs || !same {
		fixed = ""
	}
	return fixed, withFix, pkgs
}
