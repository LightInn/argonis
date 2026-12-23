package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/store"
)

// À faire à l'échelle d'un vrai parc : un principal compte une centaine de gestes, « Ensuite »
// faisait près de cent lignes et les gestes d'entretien (sauvegarde absente, Argonis en retard,
// cibles non lues) arrivaient en dernier, là où personne ne descend. Rien n'est caché pour
// autant : l'entretien a sa bande, sous « Maintenant », et la traîne de « Ensuite » se replie
// par genre, un pli par genre qui dit combien de gestes il réunit et se charge à son dépliage.
// Les comptes restent ceux des onglets : des gestes, pas des lignes.

const (
	// laterShown : les premières lignes de « Ensuite », montrées telles quelles ; la suite se
	// replie par genre.
	laterShown = 8
	// upkeepShown : au-delà, la bande d'entretien dit une ligne par genre.
	upkeepShown = 5
	// overviewNext : les lignes de « Ensuite » sur l'Aperçu, avant les genres en liens.
	overviewNext = 5

	partUpkeep = "upkeep"

	pathKind = "/correctifs/genre"
	paramGrp = "g"
)

// upkeep : un geste d'entretien, rangé dans la bande à part. Il ne corrige aucune faille qui
// vous concerne et n'est ni urgent ni une exposition à vérifier : la règle du rapport de la
// semaine (notify), pour que la bande, l'Aperçu et le rapport disent le même nombre.
func upkeep(a *store.Action) bool { return !a.Urgent && a.Relevant == 0 && !a.ToCheck }

// upkeepRows : les lignes de l'entretien. Ce qui ne vient d'aucune faille (sauvegarde absente,
// Argonis en retard, cibles non lues, nœuds sans Argonis) passe devant les gestes qui ne
// corrigent que du bruit, sinon dans l'ordre du plan.
func upkeepRows(as []store.Action) []actionRow {
	slices.SortStableFunc(as, func(p, q store.Action) int { return cmp.Compare(min(p.Fixes, 1), min(q.Fixes, 1)) })
	return actionRows(as)
}

// kindGroup : les lignes d'un genre de geste, repliées en une.
type kindGroup struct {
	Kind string
	// Genre, Part : les colonnes du tableau, comme sur une ligne de geste.
	Genre, Part string
	Noun        string // « 31 reconstructions sur une base à jour »
	Where       string // « 14 projets » ; vide s'il ne dit rien de plus que le nombre de gestes
	Gain        string // « jusqu'à 40 corrigées par geste » ; vide si le genre n'en corrige aucune
	N           int    // gestes
	// IDs : les gestes du pli, dont les ancres restent sur la page tant qu'il n'est pas chargé
	// (un lien vers l'un d'eux ouvre le pli).
	IDs []string
	// Lazy : adresse des lignes, chargées au dépliage (À faire) ; Href : la page du genre
	// (Aperçu).
	Lazy, Href string
	Rows       []actionRow
}

// Text : la ligne en une phrase, pour l'Aperçu et les lecteurs d'écran.
func (g kindGroup) Text() string {
	parts := []string{g.Noun}
	for _, s := range []string{g.Where, g.Gain} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " · ")
}

// kindNouns : un geste de chaque genre, au singulier et au pluriel (ActExpose : store.ExposeNouns,
// selon qu'ils ferment ou vérifient).
var kindNouns = map[string][2]string{
	store.ActHost:     {"machine à mettre à jour", "machines à mettre à jour"},
	store.ActImage:    {"image plus récente", "images plus récentes"},
	store.ActRebuild:  {"reconstruction sur une base à jour", "reconstructions sur une base à jour"},
	store.ActDep:      {"dépendance directe à monter", "dépendances directes à monter"},
	store.ActDeps:     {"lot de dépendances indirectes", "lots de dépendances indirectes"},
	store.ActMitigate: {"exposition à réduire", "expositions à réduire"},
	store.ActService:  {"service de l'hôte", "services de l'hôte"},
	store.ActKernel:   {"noyau à mettre à jour", "noyaux à mettre à jour"},
	store.ActRestart:  {"redémarrage en attente", "redémarrages en attente"},
	store.ActHarden:   {"base mal réglée", "bases mal réglées"},
	store.ActOSEnd:    {"système en fin de support", "systèmes en fin de support"},
	store.ActArgonis:  {"Argonis à mettre à jour", "Argonis à mettre à jour"},
	store.ActBackup:   {"base sans sauvegarde trouvée", "bases sans sauvegarde trouvée"},
	store.ActCoverage: {"nœud sans Argonis", "nœuds sans Argonis"},
	store.ActUnread:   {"lot de cibles non lues", "lots de cibles non lues"},
	store.ActVersion:  {"version non déterminée", "versions non déterminées"},
}

// kindPlaces : ce que désigne le projet d'un geste de ce genre (projet par défaut) ; vide, il
// ne se compte pas.
var (
	placeMachine = [2]string{"machine", kindMachines}
	kindPlaces   = map[string][2]string{
		store.ActHost: placeMachine, store.ActKernel: placeMachine, store.ActRestart: placeMachine,
		store.ActService: placeMachine, store.ActOSEnd: placeMachine, store.ActArgonis: placeMachine,
		store.ActCoverage: {"cluster", "clusters"}, store.ActUnread: {}, store.ActVersion: {},
	}
)

func pick(n int, forms [2]string) string {
	if n > 1 {
		return forms[1]
	}
	return forms[0]
}

// foldKinds garde les shown premières lignes et replie les suivantes par genre, dans l'ordre où
// chaque genre apparaît.
func foldKinds(rows []actionRow, shown int) ([]actionRow, []kindGroup) {
	if len(rows) <= shown {
		return rows, nil
	}
	var groups []kindGroup
	idx := map[string]int{}
	for _, r := range rows[shown:] {
		k := r.First.Kind
		i, ok := idx[k]
		if !ok {
			i = len(groups)
			idx[k] = i
			groups = append(groups, kindGroup{Kind: k, Genre: actionKindLabels[k]})
		}
		groups[i].Rows = append(groups[i].Rows, r)
	}
	for i := range groups {
		describe(&groups[i])
	}
	return rows[:shown], groups
}

// groupNouns : le nom des gestes du pli (singulier, pluriel). Ceux d'une base exposée disent
// s'ils ferment ou vérifient (store.ExposeNouns).
func groupNouns(g *kindGroup) [2]string {
	if g.Kind == store.ActExpose {
		checks := 0
		for _, r := range g.Rows {
			for _, a := range r.Same {
				if a.ToCheck {
					checks++
				}
			}
		}
		return store.ExposeNouns(g.N-checks, checks)
	}
	if noun, ok := kindNouns[g.Kind]; ok {
		return noun
	}
	return [2]string{"geste « " + actionKindLabels[g.Kind] + " »", "gestes « " + actionKindLabels[g.Kind] + " »"}
}

// describe compte les gestes du pli et l'écrit : combien, où, ce qu'ils corrigent.
func describe(g *kindGroup) {
	var projects []string
	most := 0 // le plus grand gain d'un geste du pli
	for _, r := range g.Rows {
		for _, a := range r.Same {
			g.N++
			g.IDs = append(g.IDs, a.ID)
			projects = addProjects(projects, a)
			most = max(most, a.Fixes)
		}
	}
	g.Noun = strconv.Itoa(g.N) + " " + pick(g.N, groupNouns(g))
	place, ok := kindPlaces[g.Kind]
	if !ok {
		place = [2]string{"projet", "projets"}
	}
	if n := len(projects); place[0] != "" && n > 0 && n < g.N {
		g.Where = count(n, place[0], place[1])
	}
	// Le plus grand gain d'un geste, pas la somme : une même faille corrigée dans dix projets
	// compterait dix fois, et le pli dépasserait le total du plan dit en tête de page.
	if most > 0 {
		done := [2]string{"corrigée", "corrigées"}
		if g.Kind == store.ActMitigate || g.Kind == store.ActExpose || g.Kind == store.ActHarden {
			done = [2]string{"contenue", "contenues"}
		}
		g.Gain = strconv.Itoa(most) + " " + pick(most, done)
		if g.N > 1 {
			g.Gain = "jusqu'à " + g.Gain + " par geste"
		}
	}
}

// lazyKinds donne à chaque pli l'adresse de ses lignes.
func lazyKinds(groups []kindGroup, base url.Values) {
	for i := range groups {
		q := url.Values{paramGrp: {groups[i].Kind}}
		for k, v := range base {
			if v[0] != "" {
				q[k] = v
			}
		}
		groups[i].Lazy = pathKind + "?" + q.Encode()
	}
}

// linkKinds : sur l'Aperçu, un pli renvoie à la page de son genre plutôt que de se déplier.
func linkKinds(groups []kindGroup) {
	for i := range groups {
		groups[i].Href = "/correctifs?kind=" + url.QueryEscape(groups[i].Kind)
	}
}

// gesteKind : les lignes d'un pli de À faire, chargées à son dépliage, depuis le même plan rangé
// de la même façon.
func (s *Server) gesteKind(w http.ResponseWriter, r *http.Request) {
	key := s.pageKey(r)
	if s.serveCached(w, r, key) {
		return
	}
	plan, err := s.Store.Actions(r.Context(), "", "")
	if err != nil {
		s.fail(w, err)
		return
	}
	q := r.URL.Query()
	d := newCorrectifs(plan, q)
	d.arrange()
	groups := d.LaterKinds
	switch q.Get(paramPart) {
	case partUpkeep:
		groups = d.UpkeepKinds
	case partPrepare:
		groups = d.PrepareKinds
	}
	for _, g := range groups {
		if g.Kind == q.Get(paramGrp) {
			s.renderCached(w, r, key, pageCorrectifs, "kindrows", g.Rows)
			return
		}
	}
	// Plus de pli de ce genre : tout a été fait, décidé, ou la liste a raccourci.
	s.render(w, pageCorrectifs, "kindrows-gone", nil)
}
