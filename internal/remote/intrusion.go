package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/store"
)

// Contrôle d'intrusion (champs et routes ajoutés, voir docs/api.md). Aucun secret : seulement
// des noms de comptes, des empreintes de clés publiques, des adresses et des chemins.

// IntrusionRun est le dernier passage d'une machine et ce qu'il a coûté.
type IntrusionRun struct {
	At         string `json:"at"` // fin du passage, RFC 3339
	DurationMS int64  `json:"duration_ms"`
	OK         bool   `json:"ok"`
	Incomplete bool   `json:"incomplete"`
	Files      int64  `json:"files"`
	Bytes      int64  `json:"bytes"`
	CPUms      int64  `json:"cpu_ms"`
	Message    string `json:"message,omitempty"`
}

// IntrusionNode résume une machine : dernier passage et état de sa référence.
type IntrusionNode struct {
	Node string `json:"node"`
	// État pour le résumé du parc, le premier qui s'applique : watch (signaux ouverts ou en
	// cours), unverified (jamais contrôlée, passage raté, incomplet, impossible ou plus vieux
	// que 36 h), pending (référence à valider), healthy. Jamais healthy sans contrôle complet.
	State     string        `json:"state"`
	LastRun   *IntrusionRun `json:"last_run,omitempty"`
	Baseline  bool          `json:"baseline"`  // une référence existe
	Validated bool          `json:"validated"` // elle est validée en entier
	// Monitored (ajouté) : la machine est surveillée (validée au moins en partie) ; ce qui
	// attend encore (pending) signale s'il change.
	Monitored  bool              `json:"monitored"`
	Pending    int               `json:"pending"`              // éléments en attente de validation
	Unreadable map[string]string `json:"unreadable,omitempty"` // contrôles impossibles et leur motif
	// Contrôles indisponibles sur cette machine (rien à lire : pas de journal d'authentification
	// ni de journald lisible…) et leur motif. Ils n'empêchent pas de la dire saine.
	Unavailable map[string]string `json:"unavailable,omitempty"`
	Skipped     []string          `json:"skipped,omitempty"` // contrôles non faits (budget de temps épuisé)
	// Ce que valider la référence validerait : à relire avant de valider. Les éléments à
	// regarder (expected faux) viennent d'abord, puis ceux qui sont démontrablement d'origine.
	PendingEntries []IntrusionEntry `json:"pending_entries,omitempty"`
	PendingDigest  string           `json:"pending_digest,omitempty"` // à renvoyer tel quel à la validation
	PendingReview  int              `json:"pending_review"`           // éléments en attente qui méritent un regard
	// Éléments en attente démontrablement d'origine (paquet non modifié, compte système…).
	PendingExpected int `json:"pending_expected"`
	// PendingLots (ajouté) : la même liste rangée en lots, chacun validé d'un coup (keys et
	// digest) : les familles d'abord, puis ce qui se relit seul (single).
	PendingLots []IntrusionLot `json:"pending_lots,omitempty"`
	// Uncontrolled (ajouté) : machine de la flotte (un secondaire) dont aucun passage n'est
	// arrivé, et pourquoi (version trop ancienne, premier passage attendu). Son état est
	// unverified : elle n'est jamais lue comme saine.
	Uncontrolled string `json:"uncontrolled,omitempty"`

	pending []store.BaselineEntry // pour les éléments partagés du parc
}

// IntrusionEntry est un élément en attente de validation (aucun secret : titre, clé, chemin).
type IntrusionEntry struct {
	Check string `json:"check"`
	Key   string `json:"key"`
	Title string `json:"title"`
	Path  string `json:"path,omitempty"`
	// Expected : démontrablement d'origine. Reason dit pourquoi (quel paquet l'a livré), ou ce
	// qui mérite un regard.
	Expected bool   `json:"expected"`
	Reason   string `json:"reason,omitempty"`
	// IfNotMine : pour un élément à regarder, que faire s'il n'est pas de l'utilisateur, en une
	// phrase avec sa commande.
	IfNotMine string `json:"if_not_mine,omitempty"`
	Lot       string `json:"lot,omitempty"` // le lot de l'élément (pending_lots), ajouté
	// Program (ajouté) : pour un port, le programme qui l'écoute, lu par le collecteur au dernier
	// passage (« nginx, unité nginx.service, paquet nginx-core », « docker-proxy, conteneur web1
	// (image nginx:1.27) ») ; absent s'il ne se lit pas (machine virtuelle) : la commande de
	// if_not_mine le montre alors.
	Program string `json:"program,omitempty"`
}

// IntrusionLot : des éléments en attente qui se valident ensemble. Une famille (ports publiés
// par Docker, connexions SSH d'un compte, fichiers écrits sur place dans un dossier, groupes
// sans membre ni droit, éléments d'origine…), ou, single vrai, ce qui donne un accès et se
// relit seul (clé, sudoers, compte, PAM, sshd, port ouvert qu'aucun conteneur ne publie).
type IntrusionLot struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Contains string   `json:"contains,omitempty"` // ce qu'il contient ; seul, pourquoi le regarder
	Command  string   `json:"command,omitempty"`  // la commande qui le montre sur la machine
	Single   bool     `json:"single"`
	Count    int      `json:"count"`
	Keys     []string `json:"keys"`
	Digest   string   `json:"digest"`            // à renvoyer avec keys à la validation
	Program  string   `json:"program,omitempty"` // ajouté : hors lot, le programme qui écoute un port
}

// IntrusionSignal : change vaut rule, added, modified ou removed ; status open, in_progress,
// accepted ou false_positive.
type IntrusionSignal struct {
	ID         int64  `json:"id"`
	Node       string `json:"node"`
	Check      string `json:"check"`
	Key        string `json:"key"`
	Change     string `json:"change"`
	Severity   string `json:"severity"` // critique, haute, moyenne ou basse
	Title      string `json:"title"`
	Detail     string `json:"detail,omitempty"`
	Status     string `json:"status"`
	StatusNote string `json:"status_note,omitempty"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
	Closed     bool   `json:"closed"`
	// Écart à la référence, lisible : ce qu'elle contenait (before) et ce que la machine
	// contient (after), « absent » d'un côté pour un ajout ou un retrait ; package : le paquet
	// qui livre le fichier, s'il est connu.
	Before  string `json:"before,omitempty"`
	After   string `json:"after,omitempty"`
	Package string `json:"package,omitempty"`
	// Program (ajouté) : pour un port, le programme qui l'écoute, tel que le dernier passage l'a lu.
	Program string `json:"program,omitempty"`
	// NotMe : que faire si ce n'est pas le fait de l'utilisateur, en trois étapes concrètes.
	// « C'est moi » : triage accepted (un écart est alors intégré à la référence).
	NotMe []string `json:"not_me,omitempty"`
	// Verify : la commande qui montre l'élément sur la machine ; Undo : comment revenir à la
	// référence, avec sa commande.
	Verify string `json:"verify,omitempty"`
	Undo   string `json:"undo"`
	// AcceptedAt (ajouté) : règle absolue écartée avec sa justification (status_note), depuis
	// quand ; son signal est clos tant que l'élément ne change pas. DecidedBy : par qui.
	AcceptedAt string `json:"accepted_at,omitempty"`
	DecidedBy  string `json:"decided_by,omitempty"`
	// SameOn (ajouté) : autres machines où le même élément est encore signalé ; triage avec
	// everywhere les décide en une fois.
	SameOn []string `json:"same_on,omitempty"`
}

// IntrusionReport est la réponse de GET /api/v1/intrusion et de l'outil MCP argonis_intrusion.
type IntrusionReport struct {
	Nodes   []IntrusionNode   `json:"nodes"`
	Signals []IntrusionSignal `json:"signals"`
	// Accepted (ajouté) : les règles absolues acceptées en vigueur, closes, avec leur
	// justification. status open les retire de la référence et rouvre leur signal.
	Accepted []IntrusionAccepted `json:"accepted,omitempty"`
	// Fleet compte les machines par état (state) ; summary le dit en une phrase.
	Fleet IntrusionFleet `json:"fleet"`
	// Éléments à regarder que plusieurs références en attente ont à l'identique (même
	// contrôle, même clé, même contenu) : à relire une fois pour toutes ces machines.
	SharedPending []IntrusionShared `json:"shared_pending,omitempty"`
}

// IntrusionAccepted est une règle absolue écartée par l'utilisateur, entrée dans la référence :
// quoi, où, pourquoi, quand et par qui.
type IntrusionAccepted struct {
	ID         int64  `json:"id"`
	Node       string `json:"node"`
	Check      string `json:"check"`
	Key        string `json:"key"`
	Title      string `json:"title"`
	Detail     string `json:"detail,omitempty"`
	Status     string `json:"status"` // accepted ou false_positive
	StatusNote string `json:"status_note"`
	AcceptedAt string `json:"accepted_at"`
	DecidedBy  string `json:"decided_by,omitempty"`
}

// IntrusionFleet résume le parc : « 3 machines saines, 1 à regarder, 1 non vérifiée ».
type IntrusionFleet struct {
	Healthy    int    `json:"healthy"`
	Watch      int    `json:"watch"`
	Unverified int    `json:"unverified"`
	Pending    int    `json:"pending"`
	Monitored  int    `json:"monitored"` // ajouté en v0.18
	Summary    string `json:"summary"`
}

// IntrusionShared est un élément à regarder présent à l'identique sur plusieurs machines.
type IntrusionShared struct {
	Check  string   `json:"check"`
	Key    string   `json:"key"`
	Title  string   `json:"title"`
	Reason string   `json:"reason,omitempty"`
	Nodes  []string `json:"nodes"`
}

// intrusionNode décrit une machine : son dernier passage et, tant que sa référence n'est
// pas validée, ce qu'elle contient.
// on : où lancer ses commandes (depuis l'hôte d'un invité).
func intrusionNode(ctx context.Context, st *store.Store, n store.IntrusionNode, active int, on intrusion.On) (IntrusionNode, error) {
	o := IntrusionNode{Node: n.Node, Baseline: n.Baseline, Validated: n.Validated, Monitored: n.Monitored, Pending: n.Pending, Uncontrolled: n.Uncontrolled}
	o.State = n.State(active, time.Now())
	if r := n.LastRun; r != nil {
		o.LastRun = &IntrusionRun{
			At: r.FinishedAt.UTC().Format(time.RFC3339), DurationMS: r.FinishedAt.Sub(r.StartedAt).Milliseconds(),
			OK: r.OK, Incomplete: r.Incomplete, Files: r.Files, Bytes: r.Bytes, CPUms: r.CPUms, Message: r.Message,
		}
		o.Unreadable, o.Unavailable, o.Skipped = r.Unreadable, nilIfEmpty(r.Unavailable), r.Skipped
	}
	if n.Validated {
		return o, nil
	}
	pend, err := st.PendingBaseline(ctx, n.Node)
	if err != nil {
		return o, err
	}
	o.pending = pend
	lotOf := map[string]string{}
	for _, l := range store.PendingLots(pend) {
		o.PendingLots = append(o.PendingLots, IntrusionLot{
			ID: l.ID, Title: l.Title, Contains: l.Contains, Command: runOn(on, l.Command), Single: l.Single,
			Count: len(l.Entries), Keys: l.Keys(), Digest: l.Digest, Program: l.Program,
		})
		for _, e := range l.Entries {
			lotOf[e.Check+"\x00"+e.Key] = l.ID
		}
	}
	review, expected := store.SplitPending(pend)
	for _, e := range append(review, expected...) {
		ent := IntrusionEntry{Check: e.Check, Key: e.Key, Title: e.Title, Path: e.Path, Expected: e.Expected, Reason: e.Reason, Lot: lotOf[e.Check+"\x00"+e.Key], Program: e.Program}
		if !e.Expected {
			ent.IfNotMine = on.IfNotMine(e.Check, e.Key, e.Path, e.Program)
		}
		o.PendingEntries = append(o.PendingEntries, ent)
	}
	o.PendingDigest = store.PendingDigest(pend)
	o.PendingReview, o.PendingExpected = len(review), len(expected)
	return o, nil
}

func nilIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

// BuildIntrusion lit l'état des contrôles. node vide : toutes les machines ; closed : avec les signaux clos.
func BuildIntrusion(ctx context.Context, st *store.Store, node string, closed bool) (IntrusionReport, error) {
	out := IntrusionReport{Nodes: []IntrusionNode{}, Signals: []IntrusionSignal{}}
	nodes, err := st.IntrusionNodes(ctx, store.ScopeOf(ctx))
	if err != nil {
		return out, err
	}
	sigs, err := st.IntrusionSignals(ctx, store.ScopeOf(ctx), node, closed)
	if err != nil {
		return out, err
	}
	active := activeByNode(sigs)
	guests, err := st.GuestExec(ctx)
	if err != nil {
		return out, err
	}
	var fleet store.Fleet
	byNode := map[string][]store.BaselineEntry{}
	for _, n := range nodes {
		if node != "" && n.Node != node {
			continue
		}
		o, err := intrusionNode(ctx, st, n, active[n.Node], intrusion.On(guests[n.Node]))
		if err != nil {
			return out, err
		}
		fleet.Add(o.State)
		if len(o.pending) > 0 {
			byNode[o.Node] = o.pending
		}
		out.Nodes = append(out.Nodes, o)
	}
	out.Fleet = IntrusionFleet{
		Healthy: fleet.Healthy, Watch: fleet.Watch, Unverified: fleet.Unverified, Pending: fleet.Pending,
		Monitored: fleet.Monitored, Summary: fleet.Summary(),
	}
	out.SharedPending = sharedPending(byNode)
	for _, g := range sigs {
		on := intrusion.On(guests[g.Node])
		out.Signals = append(out.Signals, IntrusionSignal{
			ID: g.ID, Node: g.Node, Check: g.Check, Key: g.Key, Change: g.Change, Severity: g.Severity,
			Title: g.Title, Detail: g.Detail, Status: g.Status, StatusNote: g.StatusNote,
			FirstSeen: g.FirstSeen.UTC().Format(time.RFC3339), LastSeen: g.LastSeen.UTC().Format(time.RFC3339), Closed: g.Closed,
			Before: g.Before, After: g.After, Package: g.Package, Program: g.Program,
			NotMe:      on.NotMe(g.Check, g.Key, g.Path, g.Package, g.Program, g.Change, g.FirstSeen),
			Verify:     on.Verify(g.Check, g.Key, g.Path, g.Package),
			Undo:       on.Undo(g.Check, g.Key, g.Path, g.Package, g.Program, g.Change),
			AcceptedAt: rfc3339(g.AcceptedAt), DecidedBy: g.DecidedBy, SameOn: g.Same,
		})
	}
	acc, err := st.AcceptedIntrusions(ctx, store.ScopeOf(ctx), node)
	for _, g := range acc {
		out.Accepted = append(out.Accepted, IntrusionAccepted{
			g.ID, g.Node, g.Check, g.Key, g.Title, g.Detail, g.Status, g.StatusNote, rfc3339(g.AcceptedAt), g.DecidedBy,
		})
	}
	return out, err
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// runOn : la commande lancée là où il faut, rien si elle est vide.
func runOn(on intrusion.On, c string) string {
	if c == "" {
		return ""
	}
	return on.Run(c)
}

// activeByNode compte les signaux ouverts ou en cours de chaque machine.
func activeByNode(sigs []store.IntrusionSignal) map[string]int {
	active := map[string]int{}
	for _, g := range sigs {
		if g.Active() {
			active[g.Node]++
		}
	}
	return active
}

// sharedPending : les éléments à regarder que plusieurs références en attente partagent.
func sharedPending(byNode map[string][]store.BaselineEntry) []IntrusionShared {
	if len(byNode) < 2 {
		return nil
	}
	shared, _ := store.SharePending(byNode)
	out := make([]IntrusionShared, 0, len(shared))
	for _, e := range shared {
		out = append(out, IntrusionShared{e.Check, e.Key, e.Title, e.Reason, e.Nodes})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Server) intrusion(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	q := r.URL.Query()
	out, err := BuildIntrusion(ctx, s.Store, q.Get("node"), q.Get("closed") == "1")
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// IntrusionValidateRequest valide la référence en attente d'une machine : geste humain, voulu.
// Nodes valide plusieurs machines d'un coup (la relecture du parc), toutes ou aucune.
type IntrusionValidateRequest struct {
	Node   string                  `json:"node,omitempty"`
	Digest string                  `json:"digest,omitempty"` // pending_digest de la liste que l'utilisateur a relue
	Keys   KeyList                 `json:"keys,omitempty"`   // ajouté : un lot (pending_lots), digest étant alors le sien
	Only   KeyList                 `json:"only,omitempty"`   // ajouté : exactement ces éléments de la liste relue
	Except KeyList                 `json:"except,omitempty"` // ajouté : toute la liste relue sauf ces éléments
	Nodes  []IntrusionValidateNode `json:"nodes,omitempty"`
}

// IntrusionValidateNode : une machine et le pending_digest de sa liste relue ; avec keys
// (ajouté), un lot entier de pending_lots et son digest. Une machine peut venir une fois par lot.
// Avec only ou except (ajoutés, clés de pending_entries), une sélection dans la liste relue,
// digest restant son pending_digest : une seule entrée par machine.
type IntrusionValidateNode struct {
	Node   string  `json:"node"`
	Digest string  `json:"digest"`
	Keys   KeyList `json:"keys,omitempty"`
	Only   KeyList `json:"only,omitempty"`
	Except KeyList `json:"except,omitempty"`
}

// KeyList : des clés de la requête. Un champ absent reste nil (« toute la liste ») ; un champ
// présent mais vide, « [] » comme « null » (une tranche nil d'un client Go), devient une liste
// vide non nulle, que validatePairs refuse : seul un champ absent valide tout.
type KeyList []string

// UnmarshalJSON lit null comme une liste vide présente, et non comme un champ absent.
func (k *KeyList) UnmarshalJSON(b []byte) error {
	if string(bytes.TrimSpace(b)) == "null" {
		*k = KeyList{}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(k))
}

func (s *Server) intrusionValidate(ctx context.Context, w http.ResponseWriter, r *http.Request, _ string) {
	var req IntrusionValidateRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Node != "" || req.Digest != "" {
		req.Nodes = append(req.Nodes, IntrusionValidateNode{req.Node, req.Digest, req.Keys, req.Only, req.Except})
	}
	pairs, msg := validatePairs(req.Nodes)
	if msg != "" {
		fail(w, http.StatusBadRequest, CodeInvalid, msg)
		return
	}
	switch err := s.Store.ValidateIntrusionBaselines(ctx, pairs, time.Now()); {
	case errors.Is(err, store.ErrStale):
		fail(w, http.StatusConflict, CodeStale, err.Error())
		return
	case errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeInvalid, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	resp := map[string]any{"validated": true}
	var names []string
	for _, p := range pairs {
		if !slices.Contains(names, p.Node) {
			names = append(names, p.Node)
		}
	}
	if len(names) == 1 {
		resp["node"] = names[0]
		// Ce qui attend encore (ajouté) : les éléments laissés de côté par une sélection.
		if pend, err := s.Store.PendingBaseline(ctx, names[0]); err == nil {
			resp["pending"] = len(pend)
		}
	} else {
		resp["nodes"] = names
	}
	writeJSON(w, http.StatusOK, resp)
}

// validatePairs vérifie les machines à valider ; un message non vide dit ce qui manque.
func validatePairs(nodes []IntrusionValidateNode) ([]store.NodeDigest, string) {
	if len(nodes) == 0 || len(nodes) > 5000 {
		return nil, "node et digest, ou nodes, sont requis"
	}
	pairs := make([]store.NodeDigest, len(nodes))
	count := map[string]int{}
	for _, n := range nodes {
		count[strings.TrimSpace(n.Node)]++
	}
	for i, n := range nodes {
		pairs[i] = store.NodeDigest{Node: strings.TrimSpace(n.Node), Digest: n.Digest, Keys: n.Keys, Only: n.Only, Except: n.Except}
		switch {
		case pairs[i].Node == "":
			return nil, "node est requis"
		case pairs[i].Digest == "":
			return nil, "digest est requis : c'est le pending_digest de la liste relue"
		case n.Keys != nil && (n.Only != nil || n.Except != nil), n.Only != nil && n.Except != nil:
			return nil, "keys (un lot), only et except s'excluent"
		case emptyList(n.Keys, n.Only, n.Except):
			// Présent mais vide : ni « toute la liste » (champ absent), ni « rien ».
			return nil, "keys, only ou except vide ou null : rien n'est validé ; omettez le champ pour valider toute la liste relue"
		}
		if (n.Only != nil || n.Except != nil) && count[pairs[i].Node] > 1 {
			// La sélection porte sur la liste entière : une autre entrée l'aurait déjà changée.
			return nil, "une sélection (only, except) est la seule entrée de sa machine : " + pairs[i].Node
		}
	}
	return pairs, ""
}

// emptyList dit si l'un des champs est présent dans la requête mais vide (« [] » ou « null » :
// KeyList rend alors une liste non nulle de longueur 0 ; un champ absent reste nil).
func emptyList(lists ...KeyList) bool {
	for _, l := range lists {
		if l != nil && len(l) == 0 {
			return true
		}
	}
	return false
}

// IntrusionTriageRequest enregistre la décision de l'utilisateur sur un signal.
type IntrusionTriageRequest struct {
	ID     int64  `json:"id"`
	Status string `json:"status"` // open, in_progress, accepted ou false_positive
	Note   string `json:"note,omitempty"`
	// Everywhere (ajouté) : la même décision pour le même élément signalé sur d'autres machines (same_on).
	Everywhere bool `json:"everywhere,omitempty"`
}

func (s *Server) intrusionTriage(ctx context.Context, w http.ResponseWriter, r *http.Request, device string) {
	var req IntrusionTriageRequest
	if !decode(w, r, &req) {
		return
	}
	req.Status, req.Note = strings.TrimSpace(req.Status), strings.TrimSpace(req.Note)
	if req.ID == 0 {
		fail(w, http.StatusBadRequest, CodeInvalid, "id est requis")
		return
	}
	if len(req.Note) > 500 {
		req.Note = req.Note[:500]
	}
	ctx = store.WithActor(ctx, store.ActorDevice, device)
	nodes, err := s.Store.TriageIntrusions(ctx, store.IntrusionTriage{ID: req.ID, Status: req.Status, Note: req.Note, Everywhere: req.Everywhere}, time.Now())
	switch {
	case errors.Is(err, store.ErrInvalid):
		fail(w, http.StatusBadRequest, CodeInvalid, err.Error())
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": req.ID, "status": req.Status, "status_note": req.Note, "nodes": nodes})
}
