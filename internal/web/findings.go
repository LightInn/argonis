package web

import (
	"hash/maphash"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// findingGroup : une ligne de la liste des failles. La même faille, sur le même paquet à
// la même version, se répète d'une cible à l'autre (une image déployée dix fois) : elle
// tient en une ligne, et ses cibles se lisent au dépliage.
type findingGroup struct {
	First   store.Finding   // le constat le plus prioritaire du groupe
	Members []store.Finding // les constats montrés au dépliage, dans l'ordre de la liste
	Count   int             // constats du groupe, montrés ou non
	New     bool            // au moins un constat est apparu depuis moins de 24 h
	Tracked int             // constats suivis (statut autre qu'ouvert)
}

// More : les cibles du groupe en plus de la première.
func (g findingGroup) More() int { return g.Count - 1 }

// Hidden : les constats du groupe que le dépliage ne montre pas (la fiche faille les a tous).
func (g findingGroup) Hidden() int { return g.Count - len(g.Members) }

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
	Total    int             // lignes en tout, toutes pages comprises (liste regroupée)
	More     string          // adresse de la page suivante ("" : c'est la dernière)
}

// findingRows lit une page de la liste des failles. Hors de la fiche d'une cible et de la
// vue du bruit, la page se compte en lignes regroupées, pas en constats : une faille
// présente sur vingt cibles tient en une ligne, et ne revient pas à la page suivante.
func (s *Server) findingRows(r *http.Request, f store.FindingFilter, q url.Values) (rowPage, error) {
	now := time.Now()
	if isNoiseView(f.Relevance) || f.TargetID != "" {
		fs, more, err := s.findingsPage(r, f, q)
		p := rowPage{Findings: fs, More: more}
		if !isNoiseView(f.Relevance) {
			p.Groups = findingGroups(fs, true, now)
		}
		return p, err
	}
	want, off := f.Limit, f.Offset
	g := newRowGrouper(off, want, now)
	if err := s.Store.EachFinding(r.Context(), f, g.add); err != nil {
		return rowPage{}, err
	}
	p := g.out
	if off+want < p.Total {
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

var groupSeed = maphash.MakeSeed()

// rowGrouper forme, en un passage sur des constats triés par priorité, les lignes
// [lo, hi) de la liste. Une ligne prend le rang de son constat le plus prioritaire. Les clés
// sont des empreintes de 64 bits : huit octets par ligne vue, sans recopier de chaîne.
type rowGrouper struct {
	lo, hi int
	now    time.Time
	h      maphash.Hash
	seen   map[uint64]struct{} // toutes les lignes vues
	page   map[uint64]int      // les lignes de la page, et leur rang dans la page
	out    rowPage
}

func newRowGrouper(off, n int, now time.Time) *rowGrouper {
	off = max(off, 0)
	n = max(n, 0)
	g := &rowGrouper{lo: off, hi: off + n, now: now, seen: make(map[uint64]struct{}, 1024), page: make(map[uint64]int, n)}
	g.h.SetSeed(groupSeed)
	return g
}

func (g *rowGrouper) add(x *store.Finding) {
	g.h.Reset()
	_, _ = g.h.WriteString(x.VulnID)
	_ = g.h.WriteByte(0)
	_, _ = g.h.WriteString(x.Ecosystem)
	_ = g.h.WriteByte(0)
	_, _ = g.h.WriteString(x.Package)
	_ = g.h.WriteByte(0)
	_, _ = g.h.WriteString(x.Version)
	k := g.h.Sum64()
	i, ok := g.page[k]
	if !ok {
		if _, seen := g.seen[k]; seen {
			return // une ligne d'une autre page
		}
		g.seen[k] = struct{}{}
		id := g.out.Total
		g.out.Total++
		if id < g.lo || id >= g.hi {
			return
		}
		i = len(g.out.Groups)
		g.page[k] = i
		g.out.Groups = append(g.out.Groups, findingGroup{})
	}
	addTo(&g.out.Groups[i], x, g.now, shownMembers)
}

// groupRefs : rowGrouper sur une tranche (tests).
func groupRefs(refs []*store.Finding, off, n int, now time.Time) rowPage {
	g := newRowGrouper(off, n, now)
	for _, x := range refs {
		g.add(x)
	}
	return g.out
}

// findingGroups range des constats déjà lus en lignes ; split garde une ligne par constat
// (fiche d'une cible : la cible est déjà dans le titre).
func findingGroups(fs []store.Finding, split bool, now time.Time) []findingGroup {
	out := make([]findingGroup, 0, len(fs))
	idx := make(map[findingKey]int, len(fs))
	for i := range fs {
		x := &fs[i]
		k := findingKey{x.VulnID, x.Ecosystem, x.Package, x.Version}
		j, ok := idx[k]
		if split || !ok {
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
