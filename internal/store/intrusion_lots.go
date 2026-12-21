package store

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/intrusion"
)

// PendingLot : des éléments en attente qui se valident ensemble, d'un clic (intrusion.LotOf) :
// une famille (ports publiés par Docker, connexions SSH d'un compte, fichiers écrits sur place
// dans un dossier…), ou un seul élément hors lot (Single), qui donne un accès et se relit seul.
type PendingLot struct {
	ID       string
	Title    string // « 14 ports publiés par Docker, de 9 conteneurs » ; hors lot, le titre de l'élément
	Contains string // ce qu'il contient en une ligne ; hors lot, pourquoi le regarder
	Command  string // la commande qui le montre sur la machine
	Single   bool
	Entries  []BaselineEntry
	Digest   string // empreinte du lot et de ses éléments : à renvoyer avec les clés à la validation
	Program  string // hors lot, pour un port : le programme qui l'écoute (le premier lu, IPv4 ou IPv6)
}

// Keys : les clés des éléments du lot, à renvoyer à la validation.
func (l PendingLot) Keys() []string {
	out := make([]string, len(l.Entries))
	for i, e := range l.Entries {
		out[i] = e.Key
	}
	return out
}

// lotOf : le lot d'un élément en attente.
func lotOf(e BaselineEntry) (id, part string) {
	return intrusion.LotOf(e.Check, e.Key, e.Path, e.Reason, e.Expected)
}

// PendingLots range une liste en attente en lots : les familles, les plus grosses d'abord et
// ce qui est d'origine en dernier, puis les éléments hors lot, du plus important au moins
// important (comme SplitPending). Un élément n'est que dans un lot.
func PendingLots(entries []BaselineEntry) []PendingLot {
	type acc struct {
		lot     PendingLot
		members []intrusion.LotMember
	}
	by := map[string]*acc{}
	var order []string
	for _, e := range entries {
		id, part := lotOf(e)
		a, ok := by[id]
		if !ok {
			a = &acc{lot: PendingLot{ID: id, Single: strings.HasPrefix(id, intrusion.LotSinglePfx)}}
			by[id] = a
			order = append(order, id)
		}
		a.lot.Entries = append(a.lot.Entries, e)
		a.members = append(a.members, intrusion.LotMember{Part: part, Package: e.Package})
	}
	out := make([]PendingLot, 0, len(order))
	for _, id := range order {
		a := by[id]
		l := a.lot
		if l.Single {
			e := l.Entries[0]
			titles := make([]string, len(l.Entries))
			for i, x := range l.Entries {
				titles[i] = x.Title
			}
			l.Title, l.Contains = JoinTitles(titles), e.Reason
			for _, x := range l.Entries {
				l.Program = cmp.Or(l.Program, x.Program)
			}
			l.Command = intrusion.Verify(e.Check, e.Key, e.Path, e.Package)
		} else {
			l.Title, l.Contains, l.Command = intrusion.LotLabel(id, a.members)
		}
		l.Digest = lotDigest(id, l.Entries)
		out = append(out, l)
	}
	slices.SortStableFunc(out, func(a, b PendingLot) int {
		return cmp.Or(compareBool(a.Single, b.Single), compareBool(a.ID == intrusion.LotOrigin, b.ID == intrusion.LotOrigin),
			lotRank(a, b), cmp.Compare(len(b.Entries), len(a.Entries)), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// lotRank : hors lot, du plus important au moins important (reviewRank), ports par numéro.
func lotRank(a, b PendingLot) int {
	if !a.Single || !b.Single {
		return 0
	}
	ea, eb := a.Entries[0], b.Entries[0]
	return cmp.Or(cmp.Compare(reviewRank(ea), reviewRank(eb)), comparePorts(ea, eb))
}

// JoinTitles : « Groupe audio », « Groupe cdrom » → « Groupe audio, cdrom ». Le début commun
// est coupé après une espace ou une barre oblique, pour ne jamais couper un mot.
func JoinTitles(titles []string) string {
	if len(titles) == 1 {
		return titles[0]
	}
	prefix := titles[0]
	for _, t := range titles[1:] {
		n := 0
		for n < len(prefix) && n < len(t) && prefix[n] == t[n] {
			n++
		}
		prefix = prefix[:n]
	}
	prefix = prefix[:strings.LastIndexAny(prefix, " /")+1]
	rest := make([]string, len(titles))
	for i, t := range titles {
		rest[i] = t[len(prefix):]
	}
	return prefix + strings.Join(rest, ", ")
}

// compareBool range faux avant vrai.
func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

// lotDigest : l'empreinte d'un lot, son identifiant compris. Un élément qui change de lot
// (un port que plus aucun conteneur ne publie devient « seul ») change donc d'empreinte même
// si son contenu est le même : il se relit dans son nouveau lot.
func lotDigest(id string, entries []BaselineEntry) string {
	h := sha256.Sum256([]byte(id + "\x00" + PendingDigest(entries)))
	return hex.EncodeToString(h[:])[:24]
}

// pickLot rend le lot en attente que désignent keys, s'il est toujours celui qu'elles
// désignaient : exactement ses éléments, sans un de plus ni de moins, et la même empreinte
// (identifiant du lot compris). Sinon ErrStale, qui nomme le lot.
// pickKeys rend les éléments choisis d'une liste en attente : exactement only, ou tous sauf
// except. Une clé qui n'est pas dans la liste, ou une sélection vide, est une demande fausse.
func pickKeys(pend []BaselineEntry, only, except []string) ([]BaselineEntry, error) {
	asked := append(slices.Clone(only), except...)
	if len(asked) == 0 {
		return nil, fmt.Errorf("%w : sélection vide", ErrInvalid)
	}
	want := make(map[string]bool, len(asked))
	for _, k := range asked {
		want[k] = true
	}
	found := make(map[string]bool, len(want))
	var sub []BaselineEntry
	for _, e := range pend {
		in := want[e.Key]
		if in {
			found[e.Key] = true
		}
		if in == (len(only) > 0) {
			sub = append(sub, e)
		}
	}
	for _, k := range asked {
		if !found[k] {
			return nil, fmt.Errorf("%w : %q n'est pas dans la liste en attente", ErrInvalid, clipKey(k))
		}
	}
	if len(sub) == 0 {
		return nil, fmt.Errorf("%w : la sélection ne laisse rien à valider", ErrInvalid)
	}
	return sub, nil
}

// clipKey borne une clé reçue avant de la citer dans une erreur.
func clipKey(k string) string {
	if len(k) <= 200 {
		return k
	}
	return strings.ToValidUTF8(k[:200], "") + "…"
}

func pickLot(pend []BaselineEntry, keys []string, digest string) ([]BaselineEntry, error) {
	want := make(map[string]bool, len(keys))
	for _, k := range keys {
		want[k] = true
	}
	for _, l := range PendingLots(pend) {
		in := 0
		for _, e := range l.Entries {
			if want[e.Key] {
				in++
			}
		}
		switch {
		case in == 0:
			continue
		case in < len(l.Entries) || in < len(want) || l.Digest != digest:
			return nil, fmt.Errorf("lot « %s » : %w", l.Title, ErrStale)
		}
		return l.Entries, nil
	}
	return nil, fmt.Errorf("un élément n'est plus à relire : %w", ErrStale)
}
