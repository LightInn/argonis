package web

import (
	"context"
	"errors"
	"hash/fnv"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// « Revérifier » sur un geste : le dashboard dépose la demande (store.RequestRecheck), le
// collecteur relit les seules cibles du geste, puis la ligne dit « corrigé ✓ » ou « encore là ».

// États d'une revérification affichés sur la ligne du geste.
const (
	recheckNone    = ""        // jamais revérifié (ou il y a plus de store.RecheckKeep)
	recheckPending = "pending" // le collecteur relit les cibles
	recheckFixed   = "fixed"   // toutes les cibles relues, plus aucune faille revérifiée corrigée par ce geste
	recheckStill   = "still"   // le geste s'applique encore à une cible relue
	recheckUnread  = "unread"  // des cibles non relues, et rien sur celles relues : aucune conclusion
)

// recheckSlow : au-delà, une revérification en cours fait dire que le collecteur tarde.
const recheckSlow = 30 * time.Minute

// recheckView : le bouton « Revérifier » et l'état de la dernière revérification d'un geste.
type recheckView struct {
	ActionID         string
	State            string
	Remaining, Total int       // toutes les cibles relues : failles encore là, failles revérifiées
	At               time.Time // fin de la revérification (début tant qu'elle est en cours)
	Message          string    // la revérification tarde, ou la demande n'a pas pu être déposée
	Unread           []string  // ce qui n'a pas été relu, et pourquoi (« node2 n'a pas répondu »)
	StillOn          string    // revérification partielle : les cibles relues où le geste s'applique encore
	// État « still », toutes les cibles relues : Partly, des failles sont parties ; Detail, ce qui est
	// parti et ce qui reste (« les 2 exploitées sont corrigées ; reste log4j-core → 2.25.4 (4 failles) »).
	Partly bool
	Detail string
	// Urgent : le geste est encore urgent ; sinon « Encore là » n'est pas en rouge, ce qui reste
	// attend son tour.
	Urgent    bool
	StatusURL string // sondage tant que State vaut pending
}

func recheckStatusURL(actionID string) string {
	return "/actions/recheck/status?" + url.Values{"action": {actionID}}.Encode()
}

// newRecheckView : l'état de la revérification r (ok faux : aucune) du geste actionID ; a est
// le geste tel que le plan affiché le décrit, nil s'il en a disparu. fresh : ce plan contient
// tout ce que l'analyse a écrit (sinon la revérification reste « en cours » le temps du calcul).
//
// Rien n'est conclu sur une cible non relue : « Corrigé » demande que toutes les cibles du
// geste aient été relues ; « Encore là », que le geste s'applique encore à l'une des relues.
func newRecheckView(actionID string, r store.Recheck, ok bool, a *store.Action, fresh bool) recheckView {
	v := recheckView{ActionID: actionID}
	if !ok {
		return v
	}
	v.Unread = r.UnreadReasons()
	if !r.Done() || !fresh {
		v.State, v.At, v.StatusURL = recheckPending, r.RequestedAt, recheckStatusURL(actionID)
		if !r.Done() && time.Since(r.RequestedAt) > recheckSlow {
			v.Message = "toujours en attente : le collecteur est-il démarré ?"
		}
		return v
	}
	v.At, v.Total = r.DoneAt, len(r.Vulns)
	v.Urgent = a != nil && a.Urgent
	if len(v.Unread) == 0 {
		o := r.Outcome(a)
		v.Remaining = o.Remaining
		v.State = recheckFixed
		if v.Remaining > 0 {
			v.State, v.Partly, v.Detail = recheckStill, v.Remaining < v.Total, recheckDetail(o)
		}
		return v
	}
	var still []string
	for _, t := range r.Read() {
		if a != nil && a.OnTarget(t.ID) && !slices.Contains(still, t.Name) {
			still = append(still, t.Name)
		}
	}
	v.State = recheckUnread
	if len(still) > 0 {
		v.State, v.StillOn = recheckStill, strings.Join(still, ", ")
	}
	return v
}

// recheckDetail : ce qui est parti, puis ce qui reste, en une phrase (« les 2 exploitées sont
// corrigées ; reste log4j-core → 2.25.4 (4 failles) »).
func recheckDetail(o store.RecheckOutcome) string {
	var gone string
	switch n := o.Total - o.Remaining; {
	case o.KEVGone > 0 && o.KEVLeft == 0 && o.KEVGone == 1:
		gone = "l'exploitée est corrigée"
	case o.KEVGone > 0 && o.KEVLeft == 0:
		gone = "les " + strconv.Itoa(o.KEVGone) + " exploitées sont corrigées"
	case n > 0:
		gone = strconv.Itoa(n) + " des " + strconv.Itoa(o.Total) + " failles " + plural(n, "corrigée", "corrigées")
	case o.Total == 1:
		gone = "la faille est toujours là"
	default:
		gone = "aucune des " + strconv.Itoa(o.Total) + " failles n'a disparu"
	}
	if len(o.Left) == 0 {
		if o.Remaining == o.Total {
			return gone
		}
		return gone + " ; " + strconv.Itoa(o.Remaining) + " " + plural(o.Remaining, "toujours présente", "toujours présentes")
	}
	var b strings.Builder
	b.WriteString(gone + " ; reste ")
	for i, l := range o.Left[:min(3, len(o.Left))] {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(l.Name)
		if l.To != "" {
			b.WriteString(" → " + l.To)
		}
		b.WriteString(" (" + strconv.Itoa(l.Vulns) + " " + plural(l.Vulns, "faille", "failles") + ")")
	}
	if rest := len(o.Left) - 3; rest > 0 {
		b.WriteString(" et " + strconv.Itoa(rest) + " " + plural(rest, "autre", "autres"))
	}
	return b.String()
}

// recheckIndex garde quelques secondes les revérifications récentes, lues par chaque rendu
// d'un geste : une lecture de la base par page, pas une par geste. Une par périmètre (dossier
// et étiquette) : vue d'un dossier, une revérification ne garde que ses cibles.
type recheckIndex struct {
	mu sync.Mutex
	by map[string]*recheckEntry
}

type recheckEntry struct {
	at    time.Time
	m     map[string]store.Recheck
	stamp string // résumé de m, pour la clé du cache des pages
}

// maxRecheckScopes borne les périmètres gardés (un nom de dossier vient de l'adresse).
const maxRecheckScopes = 64

// rechecks : les revérifications récentes par geste vues du périmètre sc (son dossier et son
// étiquette), et leur résumé.
func (s *Server) rechecks(ctx context.Context, sc store.Scope) (map[string]store.Recheck, string) {
	sc = store.Scope{Folder: sc.Folder, Label: sc.Label} // la vue ne dépend que d'eux (store.Rechecks)
	key := sc.Folder + "\x00" + sc.Label
	s.recheckC.mu.Lock()
	defer s.recheckC.mu.Unlock()
	e := s.recheckC.by[key]
	if e == nil {
		e = &recheckEntry{}
	}
	if time.Since(e.at) < 2*time.Second || s.Store == nil {
		return e.m, e.stamp
	}
	// Gardée pour toutes les pages : une requête abandonnée n'interrompt pas la lecture.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	m, err := s.Store.Rechecks(ctx, sc)
	if err != nil {
		slog.Debug("revérifications", "erreur", err)
		return e.m, e.stamp
	}
	e.at, e.m, e.stamp = time.Now(), m, recheckStamp(m)
	if s.recheckC.by == nil {
		s.recheckC.by = map[string]*recheckEntry{}
	}
	if len(s.recheckC.by) < maxRecheckScopes || s.recheckC.by[key] != nil {
		s.recheckC.by[key] = e
	}
	return m, e.stamp
}

// forgetRechecks oublie les revérifications gardées, après une demande.
func (s *Server) forgetRechecks() {
	s.recheckC.mu.Lock()
	for _, e := range s.recheckC.by {
		e.at = time.Time{}
	}
	s.recheckC.mu.Unlock()
}

// recheckStamp résume les revérifications : il change dès que l'une est demandée ou close.
func recheckStamp(m map[string]store.Recheck) string {
	if len(m) == 0 {
		return ""
	}
	ids := make([]int64, 0, len(m))
	done := 0
	for _, r := range m {
		ids = append(ids, r.ID)
		if r.Done() {
			done++
		}
	}
	slices.Sort(ids)
	h := fnv.New64a()
	for _, id := range ids {
		_, _ = h.Write(strconv.AppendInt(nil, id, 10))
	}
	return strconv.FormatUint(h.Sum64(), 36) + "." + strconv.Itoa(done)
}

// recheckOf : l'état de revérification du geste a, vu du plan d'où il vient (fonction des
// gabarits, sans contexte).
func (s *Server) recheckOf(a store.Action) recheckView {
	m, _ := s.rechecks(context.Background(), a.Scope())
	r, ok := m[a.ID]
	if !ok { // le cas de presque tous les gestes : rien à lire, rien à allouer
		return recheckView{ActionID: a.ID}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return newRecheckView(a.ID, r, ok, &a, !ok || !r.Done() || s.covers(ctx, r))
}

// rechecked : une revérification a été demandée pour ce geste. Sans elle (presque tous les
// gestes), le gabarit rend le bouton seul, sans appel ni vue : la page À faire d'un grand parc
// en compte des centaines.
func (s *Server) rechecked(a store.Action) bool {
	m, _ := s.rechecks(context.Background(), a.Scope())
	_, ok := m[a.ID]
	return ok
}

// covers dit si le plan servi contient ce que l'analyse de la revérification r a écrit.
func (s *Server) covers(ctx context.Context, r store.Recheck) bool {
	// DoneAt est à la seconde : une seconde de marge.
	return s.Store.SnapshotCovers(ctx, r.DoneAt.Add(time.Second))
}

func (s *Server) renderRecheck(w http.ResponseWriter, v recheckView) {
	s.render(w, "partials", "recheck", v)
}

// recheck dépose la revérification d'un geste ; le collecteur (et les secondaires) relisent
// ses cibles. Le formulaire ne désigne que le geste : cibles et failles viennent du plan.
func (s *Server) recheck(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	id := r.PostForm.Get("action")
	rc, err := s.Store.RequestRecheck(r.Context(), id)
	if errors.Is(err, store.ErrRecheckNotFound) {
		s.renderRecheck(w, recheckView{ActionID: id, Message: err.Error()})
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	s.forgetRechecks()
	a, err := s.actionByID(r.Context(), id)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.renderRecheck(w, newRecheckView(id, rc, true, a, !rc.Done() || s.covers(r.Context(), rc)))
}

// recheckStatus rend l'état de la dernière revérification d'un geste (sondage htmx).
func (s *Server) recheckStatus(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return
	}
	id := r.URL.Query().Get("action")
	m, err := s.Store.Rechecks(r.Context(), store.ScopeOf(r.Context()))
	if err != nil {
		s.fail(w, err)
		return
	}
	rc, ok := m[id]
	a, err := s.actionByID(r.Context(), id) // avant covers : la lecture lance au besoin le nouveau calcul
	if err != nil {
		s.fail(w, err)
		return
	}
	fresh := !ok || !rc.Done() || s.covers(r.Context(), rc)
	if ok && rc.Done() && fresh {
		s.forgetRechecks() // la page rechargée doit le dire aussi
	}
	s.renderRecheck(w, newRecheckView(id, rc, ok, a, fresh))
}

// actionByID : le geste id du plan actuel, nil s'il n'y est plus.
func (s *Server) actionByID(ctx context.Context, id string) (*store.Action, error) {
	plan, err := s.Store.Actions(ctx, "", "")
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(plan.Actions, func(a store.Action) bool { return a.ID == id })
	if i < 0 {
		return nil, nil //nolint:nilnil // geste disparu du plan : c'est le cas « corrigé »
	}
	return &plan.Actions[i], nil
}
