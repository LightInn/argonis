package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/store"
)

type intrusionReason struct{ Check, Label, Reason string }

// checkLabels nomme les contrôles pour la page.
var checkLabels = map[string]string{
	checkAccounts: "comptes et groupes", "cles-ssh": "clés SSH", "cron": "tâches planifiées", "systemd": "unités systemd",
	"demarrage": "fichiers de démarrage", "ports": "ports en écoute", "connexions-ssh": "connexions SSH",
}

func checkLabel(id string) string {
	if l, ok := checkLabels[id]; ok {
		return l
	}
	return id
}

type intrusionSignalView struct {
	store.IntrusionSignal

	StatusLabel string
	Mine        string   // le bouton « c'est moi » : ce qu'accepter fait de la référence
	NotMe       []string // « ce n'est pas moi » : trois étapes concrètes
	Verify      string   // la commande qui montre l'élément sur la machine
	Also        string   // autres machines où le même élément est signalé (« srv2 et srv3 »)
}

// mineLabels : ce qu'accepter un écart fait de la référence. Une règle absolue n'en a pas :
// elle ne s'accepte qu'avec une justification écrite, par la liste de suivi.
var mineLabels = map[string]string{
	"added": "C'est moi : l'intégrer à la référence", "modified": "C'est moi : l'intégrer à la référence",
	"removed": "C'est moi : le retirer de la référence",
}

// signalView : le signal et ses remèdes, lancés là où il faut (on : depuis l'hôte d'un invité).
func signalView(g store.IntrusionSignal, on intrusion.On) intrusionSignalView {
	return intrusionSignalView{
		g, statusLabels[g.Status], mineLabels[g.Change],
		on.NotMe(g.Check, g.Key, g.Path, g.Package, g.Program, g.Change, g.FirstSeen),
		on.Verify(g.Check, g.Key, g.Path, g.Package),
		andNames(g.Same),
	}
}

type intrusionMachine struct {
	store.IntrusionNode

	Cost         string
	Entries      []store.BaselineEntry // toute la référence en attente : c'est elle que l'on valide
	Review       []store.BaselineEntry // ce qui mérite un regard
	ReviewRows   []reviewRow           // Review, les lignes de même contrôle et même raison regroupées
	Expected     []store.BaselineEntry // démontrablement d'origine, replié
	Digest       string                // empreinte de la liste affichée, renvoyée à la validation
	Lots         []store.PendingLot    // familles validées d'un clic (cochées d'avance)
	InLots       int                   // éléments dans Lots
	InSingles    int                   // lignes de Singles : ce que l'œil compte (le port 22 en IPv4 et IPv6 en est une)
	ToRead       int                   // ce qui attend, compté comme à l'écran (InLots + InSingles)
	Singles      []singleRow           // hors lot : ce qui donne un accès, à regarder un par un
	Signals      []intrusionSignalView
	Accepted     []intrusionSignalView // règles acceptées avec leur justification, closes : la référence
	Active       int                   // signaux ouverts ou en cours : à regarder
	Impossibles  []intrusionReason
	Unavailables []intrusionReason // contrôles indisponibles ici : n'empêchent pas de dire la machine saine
	Clean        bool
	Stale        bool   // dernier passage plus vieux que 36 h
	Unverified   bool   // jamais contrôlée, passage raté, incomplet, impossible ou trop ancien
	Why          string // si non vérifiée : pourquoi, en une ligne
	InFleet      bool   // sa référence se relit avec le parc, plus haut
}

type intrusionData struct {
	fleetWide

	Tab      string
	Version  string
	Machines []intrusionMachine
	// Stamp : l'état des passages et des signaux à l'affichage ; app.js relit la page quand
	// /intrusions/etat en donne un autre (un passage fini, après « Contrôler maintenant »).
	Stamp string
	// L'information principale, dans cet ordre : signaux à regarder, références à valider,
	// machines non vérifiées ; sinon, rien d'anormal.
	Active, Pending, Unverified int
	LastAt                      time.Time // passage le plus récent, toutes machines
	// Résumé du parc (« 3 machines saines, 1 à regarder… »), à partir de deux machines.
	Summary string
	// Plusieurs références à valider : relues ensemble, chaque élément partagé une fois.
	Fleet *fleetReview
	// Unavailable : un contrôle indisponible de la même façon sur plusieurs machines, dit une
	// fois (retiré de chacune). PodClusters : les clusters lus depuis un pod, dont des nœuds ne
	// sont contrôlés par aucun Argonis.
	Unavailable []unavailableGroup
	PodClusters []podCluster
	// Le tableau des éléments (list_intrusions.go). Total : les machines.
	List  gridView
	Lines []*intrusionLine
	Bars  []validationBar
	// FleetShown : des lignes de la relecture du parc sont affichées ; FleetWhole : toutes,
	// le bouton qui les valide peut s'offrir.
	FleetShown, FleetWhole bool
	Total                  int
}

// unavailableGroup : un contrôle indisponible sur plusieurs machines, pour le même motif.
type unavailableGroup struct {
	Label, Reason, Names string
	Count                int
}

// podCluster : un cluster lu depuis un pod, et ses nœuds qu'aucun contrôle n'atteint.
type podCluster struct {
	Cluster, Names string
	Count          int
}

// andNames : « a, b et c ».
func andNames(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " et " + names[len(names)-1]
}

// groupUnavailable rassemble les contrôles indisponibles pour le même motif sur plusieurs
// machines : une ligne calme pour toutes, plutôt qu'une sous chacune.
func groupUnavailable(machines []intrusionMachine) []unavailableGroup {
	type key struct{ check, reason string }
	nodes := map[key][]string{}
	for _, m := range machines {
		for _, u := range m.Unavailables {
			k := key{u.Check, u.Reason}
			nodes[k] = append(nodes[k], m.Node)
		}
	}
	var out []unavailableGroup
	grouped := map[key]bool{}
	for k, ns := range nodes {
		if len(ns) < 2 {
			continue
		}
		grouped[k] = true
		slices.Sort(ns)
		out = append(out, unavailableGroup{Label: checkLabel(k.check), Reason: k.reason, Names: andNames(ns), Count: len(ns)})
	}
	for i := range machines {
		machines[i].Unavailables = slices.DeleteFunc(machines[i].Unavailables, func(u intrusionReason) bool { return grouped[key{u.Check, u.Reason}] })
	}
	slices.SortFunc(out, func(a, b unavailableGroup) int { return cmp.Compare(a.Label+a.Reason, b.Label+b.Reason) })
	return out
}

// fleetLines : ce qui se dit une fois pour tout le parc. Le résumé, ce qu'Argonis ne peut pas
// contrôler (un contrôle indisponible partout de la même façon, les nœuds d'un cluster lu
// depuis un pod), puis les références à relire ensemble.
func (s *Server) fleetLines(ctx context.Context, d *intrusionData, fleet *store.Fleet) error {
	if len(d.Machines) > 1 {
		d.Summary = fleet.Summary()
	}
	d.Unavailable = groupUnavailable(d.Machines)
	d.Fleet = newFleetReview(d.Machines)
	pods, err := s.Store.PodClusters(ctx, store.ScopeOf(ctx))
	d.PodClusters = podClusters(pods, d.Machines)
	return err
}

// podClusters : pour chaque cluster lu depuis un pod, ses nœuds qu'aucune machine contrôlée ne
// porte (le nœud lui-même, ou l'instance « hôte.nœud » d'une source comme Incus).
func podClusters(by map[string][]string, machines []intrusionMachine) []podCluster {
	controlled := func(n string) bool {
		return slices.ContainsFunc(machines, func(m intrusionMachine) bool { return m.Node == n || strings.HasSuffix(m.Node, "."+n) })
	}
	var out []podCluster
	for _, c := range slices.Sorted(maps.Keys(by)) {
		var missing []string
		for _, n := range by[c] {
			if !controlled(n) {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			out = append(out, podCluster{Cluster: c, Names: andNames(missing), Count: len(missing)})
		}
	}
	return out
}

// fleetReview : les références en attente de plusieurs machines, relues d'un coup. Ce que
// plusieurs machines partagent à l'identique (même clé, même empreinte) se relit une fois ;
// ce qui est propre à une machine est listé sous son nom. Un seul bouton les valide toutes.
type fleetReview struct {
	Nodes    []fleetNode
	Shared   []reviewRow
	Own      []fleetOwn
	Review   int // éléments à regarder, toutes machines
	Lines    int // lignes à relire
	Expected int // éléments attendus, toutes machines
}

// singleRow : un élément hors lot, et que faire s'il n'est pas de l'utilisateur.
type singleRow struct {
	store.PendingLot

	Hint string
}

// fleetMaxReview : au-delà de ce nombre d'éléments à regarder (un serveur déjà rempli), une
// référence se relit par lots, sous son nom, et non avec celles du parc.
const fleetMaxReview = 15

// fleetNode : une machine de la relecture ; Why, si elle est non vérifiée, dit pourquoi.
type fleetNode struct{ Node, Digest, Why string }

type fleetOwn struct {
	Node       string
	Unverified bool
	Rows       []reviewRow
}

var statusLabels = map[string]string{"open": "ouvert", "in_progress": "en cours", "accepted": "risque accepté", "false_positive": "faux positif"}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f Mio", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f Kio", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d o", n)
}

func (s *Server) intrusionsPage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	canonicalURL(w, r, intrusionParams, intrusionSchema(time.Now()).Parse, intrusionLegacy)
	nodes, err := s.Store.IntrusionNodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		s.fail(w, err)
		return
	}
	sigs, err := s.signalsByNode(ctx)
	if err != nil {
		s.fail(w, err)
		return
	}
	d := intrusionData{fleetWide: s.remembered(r), Tab: pageIntrusions, Version: s.Version}
	guests, err := s.intrusionContext(ctx, &d)
	if err != nil {
		s.fail(w, err)
		return
	}
	var fleet store.Fleet
	now := time.Now()
	for _, n := range nodes {
		m, err := s.intrusionMachine(ctx, n, sigs[n.Node], intrusion.On(guests[n.Node]))
		if err != nil {
			s.fail(w, err)
			return
		}
		d.Machines = append(d.Machines, m)
		fleet.Add(n.State(m.Active, now))
		d.Active += m.Active
		if m.Baseline && !m.Validated && !m.Monitored { // surveillée : ce qui attend signale s'il change
			d.Pending++
		}
		if m.Unverified {
			d.Unverified++
		}
		if m.LastRun != nil && m.LastRun.FinishedAt.After(d.LastAt) {
			d.LastAt = m.LastRun.FinishedAt
		}
	}
	if err := s.fleetLines(ctx, &d, &fleet); err != nil {
		s.fail(w, err)
		return
	}
	d.Total = len(d.Machines)
	d.table(ctx, r.URL.Query(), now)
	s.render(w, pageIntrusions, "layout", d)
}

// signalsByNode : les signaux de chaque machine, clos compris, et les règles acceptées en
// vigueur (closes, montrées à part). Le tableau choisit ce qu'il montre.
func (s *Server) signalsByNode(ctx context.Context) (map[string][]store.IntrusionSignal, error) {
	all, err := s.Store.IntrusionSignals(ctx, store.ScopeOf(ctx), "", true)
	if err != nil {
		return nil, err
	}
	out := map[string][]store.IntrusionSignal{}
	for _, g := range all {
		out[g.Node] = append(out[g.Node], g)
	}
	return out, nil
}

// intrusionContext : l'empreinte de la page (relue seule quand elle change) et, pour chaque
// invité, le début de commande qui l'atteint depuis son hôte.
func (s *Server) intrusionContext(ctx context.Context, d *intrusionData) (map[string]string, error) {
	var err error
	if d.Stamp, err = s.Store.IntrusionStamp(ctx); err != nil {
		return nil, err
	}
	return s.Store.GuestExec(ctx)
}

// newFleetReview rassemble les références en attente, à partir de deux machines (nil sinon).
func newFleetReview(machines []intrusionMachine) *fleetReview {
	byNode := map[string][]store.BaselineEntry{}
	f := &fleetReview{}
	for _, m := range machines {
		if !m.Baseline || m.Validated || m.Monitored || len(m.Entries) == 0 || len(m.Review) > fleetMaxReview {
			continue
		}
		byNode[m.Node] = m.Entries
		why := ""
		if m.Unverified {
			why = cmp.Or(m.Why, "dernier passage incomplet")
		}
		f.Nodes = append(f.Nodes, fleetNode{m.Node, m.Digest, why})
		f.Review += len(m.Review)
		f.Expected += len(m.Expected)
	}
	if len(f.Nodes) < 2 {
		return nil
	}
	for i := range machines {
		if _, ok := byNode[machines[i].Node]; ok {
			machines[i].InFleet = true
		}
	}
	shared, own := store.SharePending(byNode)
	f.Shared = groupRows(len(shared), "", func(i int) (store.BaselineEntry, string) {
		e := shared[i].BaselineEntry
		e.Program = "" // celui d'une seule des machines : il peut différer sur les autres
		return e, strings.Join(shared[i].Nodes, ", ")
	})
	f.Lines = len(f.Shared)
	for _, n := range f.Nodes {
		if rows := groupReview(own[n.Node], ""); len(rows) > 0 {
			f.Own = append(f.Own, fleetOwn{n.Node, n.Why != "", rows})
			f.Lines += len(rows)
		}
	}
	return f
}

// intrusionMachine décrit une machine : ce que sa référence contient tant qu'elle n'est pas
// validée, ses signaux, son dernier passage et s'il permet de la dire saine.
// intrusionMachine décrit une machine ; on : où lancer ses commandes (depuis l'hôte d'un invité).
func (s *Server) intrusionMachine(ctx context.Context, n store.IntrusionNode, sigs []store.IntrusionSignal, on intrusion.On) (intrusionMachine, error) {
	m := intrusionMachine{IntrusionNode: n}
	if !n.Validated {
		var err error
		if m.Entries, err = s.Store.PendingBaseline(ctx, n.Node); err != nil {
			return m, err
		}
		m.Digest = store.PendingDigest(m.Entries)
		m.Review, m.Expected = store.SplitPending(m.Entries)
		m.ReviewRows = groupReview(m.Review, on)
		m.lots(on)
	}
	for _, g := range sigs {
		if !g.AcceptedAt.IsZero() {
			m.Accepted = append(m.Accepted, signalView(g, on))
			continue
		}
		m.Signals = append(m.Signals, signalView(g, on))
		if g.Active() {
			m.Active++
		}
	}
	r := n.LastRun
	if r == nil {
		m.Unverified, m.Why = true, "jamais contrôlée"
		if n.Uncontrolled != "" {
			m.Why = "non contrôlée : " + n.Uncontrolled
		}
		return m, nil
	}
	m.lastRun(r)
	m.Clean = !m.Unverified && n.Validated && m.Active == 0
	return m, nil
}

// lots range la liste en attente : les familles, cochées d'avance, puis ce qui se relit seul.
func (m *intrusionMachine) lots(on intrusion.On) {
	for _, l := range store.PendingLots(m.Entries) {
		if l.Command != "" {
			l.Command = on.Run(l.Command) // vérifier : dans l'invité, depuis son hôte
		}
		if l.Single {
			e := l.Entries[0]
			m.Singles = append(m.Singles, singleRow{l, on.IfNotMine(e.Check, e.Key, e.Path, l.Program)})
			m.InSingles += seen(l)
			continue
		}
		m.Lots = append(m.Lots, l)
		m.InLots += seen(l)
	}
	m.ToRead = m.InLots + m.InSingles
}

// seen : ce que l'œil compte d'un lot. Un lot compte ses éléments, comme son titre
// (« 22 ports publiés par Docker ») ; un élément à part, une ligne, même quand il porte deux
// adresses (le port 22 en IPv4 et en IPv6).
func seen(l store.PendingLot) int {
	if l.Single {
		return 1
	}
	return len(l.Entries)
}

// lastRun décrit le dernier passage : son coût, ses contrôles impossibles ou indisponibles,
// et s'il permet de dire la machine vérifiée.
func (m *intrusionMachine) lastRun(r *store.IntrusionRun) {
	m.Cost = fmt.Sprintf("%d fichiers, %s lus, %d ms de CPU, en %s", r.Files, humanBytes(r.Bytes), r.CPUms,
		r.FinishedAt.Sub(r.StartedAt).Round(time.Second))
	m.Impossibles, m.Unavailables = reasons(r.Unreadable), reasons(r.Unavailable)
	m.Stale = time.Since(r.FinishedAt) > store.StaleAfter
	m.Unverified = !m.Verified(time.Now())
	m.Why = unverifiedWhy(m, r)
}

// unverifiedWhy dit en une ligne ce qui empêche de dire la machine vérifiée (vide sinon).
func unverifiedWhy(m *intrusionMachine, r *store.IntrusionRun) string {
	switch {
	case !r.OK:
		return cmp.Or(r.Message, "le dernier passage a échoué")
	case m.Stale:
		return "dernier contrôle " + ago(r.FinishedAt) + " : trop ancien"
	case len(m.Impossibles) > 0:
		i := m.Impossibles[0]
		why := "contrôle des " + i.Label + " impossible : " + i.Reason
		if n := len(m.Impossibles) - 1; n > 0 {
			why += fmt.Sprintf(" (et %d autre%s)", n, map[bool]string{true: "s"}[n > 1])
		}
		return why
	case r.Incomplete:
		return "passage incomplet (budget de temps épuisé) : repris au suivant"
	}
	return ""
}

func reasons(by map[string]string) []intrusionReason {
	out := make([]intrusionReason, 0, len(by))
	for check, why := range by {
		out = append(out, intrusionReason{check, checkLabel(check), why})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Check < out[j].Check })
	return out
}

func hxOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return false
	}
	return true
}

func refreshed(w http.ResponseWriter) {
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}

// done relit la page et dit ce qui vient d'être fait : app.js garde le texte le temps du
// rechargement et l'affiche près du bouton (formulaires marqués data-said).
func done(w http.ResponseWriter, msg string) {
	w.Header().Set("HX-Refresh", "true")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, msg)
}

// staleList refuse ce qui a changé depuis l'affichage : rien n'est fait, la page se relit et
// le message s'affiche près du bouton.
func staleList(w http.ResponseWriter, msg string) {
	w.Header().Set("HX-Refresh", "true")
	http.Error(w, msg, http.StatusConflict)
}

// intrusionStamp : l'état des passages et des signaux, que la page compare au sien.
func (s *Server) intrusionStamp(w http.ResponseWriter, r *http.Request) {
	v, err := s.Store.IntrusionStamp(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, v)
}

// requestIntrusionCheck dépose la demande : le collecteur (seul à pouvoir lire les machines) la prend.
func (s *Server) requestIntrusionCheck(w http.ResponseWriter, r *http.Request) {
	if !hxOnly(w, r) {
		return
	}
	if err := s.Store.SetMeta(r.Context(), store.MetaIntrusionRequest, time.Now().UTC().Format(time.RFC3339)); err != nil {
		s.fail(w, err)
		return
	}
	done(w, "Contrôle demandé : le collecteur le lance d'ici une dizaine de secondes, la page se relira seule à la fin.")
}

// validateIntrusion valide une ou plusieurs références (la relecture du parc envoie chaque
// machine avec l'empreinte de sa liste). Si une liste a changé depuis l'affichage, rien n'est
// validé : la page se relit.
func (s *Server) validateIntrusion(w http.ResponseWriter, r *http.Request) {
	if !hxOnly(w, r) {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return
	}
	if lots := r.PostForm["lot"]; len(lots) > 0 || r.PostForm.Get("lots") == "1" {
		s.validateLots(w, r, lots)
		return
	}
	nodes, digests := r.PostForm["node"], r.PostForm["digest"]
	if len(nodes) == 0 || len(nodes) != len(digests) || len(nodes) > 500 {
		http.Error(w, "machine ou empreinte de la liste manquante", http.StatusBadRequest)
		return
	}
	pairs := make([]store.NodeDigest, len(nodes))
	for i := range nodes {
		pairs[i] = store.NodeDigest{Node: strings.TrimSpace(nodes[i]), Digest: strings.TrimSpace(digests[i])}
		if pairs[i].Node == "" || pairs[i].Digest == "" {
			http.Error(w, "machine ou empreinte de la liste manquante", http.StatusBadRequest)
			return
		}
	}
	if err := s.Store.ValidateIntrusionBaselines(r.Context(), pairs, time.Now()); errors.Is(err, store.ErrStale) {
		staleList(w, err.Error())
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	if len(pairs) == 1 {
		done(w, "Référence de "+pairs[0].Node+" validée : la machine est surveillée.")
		return
	}
	done(w, "Références des "+strconv.Itoa(len(pairs))+" machines validées : elles sont surveillées.")
}

// validateLots valide les lots cochés d'une machine (« empreinte:identifiant ») : chacun tel
// qu'il a été affiché. Ce qui n'est pas coché attend, la machine passe sous surveillance.
func (s *Server) validateLots(w http.ResponseWriter, r *http.Request, picks []string) {
	node := strings.TrimSpace(r.PostForm.Get("node"))
	if node == "" || len(picks) == 0 || len(picks) > 5000 {
		http.Error(w, "cochez au moins un lot à valider : rien n'est validé.", http.StatusBadRequest)
		return
	}
	pend, err := s.Store.PendingBaseline(r.Context(), node)
	if err != nil {
		s.fail(w, err)
		return
	}
	lots := store.PendingLots(pend)
	byID := make(map[string]store.PendingLot, len(lots))
	for _, l := range lots {
		byID[l.ID] = l
	}
	subsets := make([]store.NodeDigest, 0, len(picks))
	picked := make([]store.PendingLot, 0, len(picks))
	for _, p := range picks {
		digest, id, cut := strings.Cut(p, ":")
		l, ok := byID[id]
		switch {
		case !cut || digest == "" || id == "":
			// Vide ou sans empreinte : la page n'envoie jamais cela, la demande est fausse.
			http.Error(w, "lot illisible (« empreinte:identifiant » attendu) : rien n'est validé.", http.StatusBadRequest)
			return
		case !ok:
			staleList(w, "Un lot a changé depuis l'affichage : rien n'est validé, relisez la liste.")
			return
		case l.Digest != digest:
			staleList(w, "Le lot « "+l.Title+" » a changé depuis l'affichage : rien n'est validé, relisez-le.")
			return
		}
		delete(byID, id) // ce qui reste attend encore ; un lot envoyé deux fois est refusé comme changé
		subsets = append(subsets, store.NodeDigest{Node: node, Digest: digest, Keys: l.Keys()})
		picked = append(picked, l)
	}
	if err := s.Store.ValidateIntrusionBaselines(r.Context(), subsets, time.Now()); errors.Is(err, store.ErrStale) {
		staleList(w, err.Error())
		return
	} else if err != nil {
		s.fail(w, err)
		return
	}
	left := 0
	for _, l := range byID {
		left += seen(l)
	}
	done(w, lotsDone(node, picked, left))
}

// lotsDone dit ce qui vient d'être validé : « 9 lots validés : 191 éléments ; 11 restent à
// regarder ». Tout se compte en éléments, comme l'en-tête de la machine (« 12 à relire ») :
// une ligne à part peut en porter plusieurs (le port 22, en IPv4 et en IPv6). left : les
// éléments qui attendent encore.
func lotsDone(node string, picked []store.PendingLot, left int) string {
	lots, singles, n := 0, 0, 0
	for _, l := range picked {
		if l.Single {
			singles++
			n++
			continue
		}
		lots++
		n += seen(l)
	}
	var b strings.Builder
	switch {
	case lots > 0 && singles > 0:
		fmt.Fprintf(&b, "%d %s et %d %s validés : %d éléments", lots, plural(lots, "lot", "lots"), singles, plural(singles, "élément à part", "éléments à part"), n)
	case lots > 0:
		fmt.Fprintf(&b, "%d %s : %d %s", lots, plural(lots, "lot validé", "lots validés"), n, plural(n, "élément", "éléments"))
	default:
		fmt.Fprintf(&b, "%d %s", singles, plural(singles, "élément validé", "éléments validés"))
	}
	if left == 0 {
		b.WriteString(" ; la référence de " + node + " est complète.")
	} else {
		fmt.Fprintf(&b, " ; %d %s à regarder.", left, plural(left, "reste", "restent"))
	}
	return b.String()
}

func (s *Server) triageIntrusion(w http.ResponseWriter, r *http.Request) {
	if !hxOnly(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "signal inconnu", http.StatusBadRequest)
		return
	}
	note := strings.TrimSpace(r.FormValue("note"))
	if len(note) > 500 {
		note = note[:500]
	}
	d := store.IntrusionTriage{ID: id, Status: r.FormValue("status"), Note: note, Everywhere: r.FormValue("everywhere") == "1"}
	if _, err := s.Store.TriageIntrusions(r.Context(), d, time.Now()); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	refreshed(w)
}

// reviewRow est une ligne à relire : un élément, ou plusieurs de même contrôle et même raison
// (les groupes où l'installation met le premier compte, les fichiers common-* de PAM…), qui
// se relisent d'un coup.
type reviewRow struct {
	Title  string
	Reason string
	// Program : pour un port, le programme qui l'écoute, quand la ligne n'en a qu'un.
	Program string
	Hint    string // que faire si ce n'est pas l'utilisateur (intrusion.IfNotMine)
	Count   int
	Nodes   string // machines qui partagent ces éléments, dans la relecture du parc
}

// groupReview regroupe les éléments consécutifs de même contrôle et même raison ; le titre
// garde le début commun des titres et énumère le reste.
func groupReview(entries []store.BaselineEntry, on intrusion.On) []reviewRow {
	return groupRows(len(entries), on, func(i int) (store.BaselineEntry, string) { return entries[i], "" })
}

// groupRows regroupe les n éléments que donne at (l'élément et les machines qui le
// partagent) : consécutifs, de même contrôle, même raison et mêmes machines.
func groupRows(n int, on intrusion.On, at func(int) (store.BaselineEntry, string)) []reviewRow {
	var rows []reviewRow
	for i := 0; i < n; {
		first, nodes := at(i)
		titles := []string{first.Title}
		hint := on.IfNotMine(first.Check, first.Key, first.Path, first.Program)
		program := first.Program
		j := i + 1
		for ; j < n; j++ {
			e, en := at(j)
			if e.Check != first.Check || e.Reason != first.Reason || en != nodes {
				break
			}
			titles = append(titles, e.Title)
			if e.Program != program {
				program = ""
			}
			if on.IfNotMine(e.Check, e.Key, e.Path, e.Program) != hint {
				hint = genericHint(first, on)
			}
		}
		rows = append(rows, reviewRow{Title: store.JoinTitles(titles), Reason: first.Reason, Program: program, Hint: hint, Count: j - i, Nodes: nodes})
		i = j
	}
	return rows
}

// genericHint : pour une ligne qui regroupe des éléments différents, la même phrase, sur un
// élément quelconque du contrôle.
func genericHint(e store.BaselineEntry, on intrusion.On) string {
	kind, _, _ := strings.Cut(e.Key, ":")
	if e.Path != "" {
		return on.IfNotMine(e.Check, kind+":<fichier>", "<fichier>", "")
	}
	return on.IfNotMine(e.Check, kind+":<nom>", "", "")
}
