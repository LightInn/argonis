package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/update"
)

// Argonis lui-même en retard (ActArgonis).
//
// Chaque version d'Argonis retire de faux urgents ou ajoute une alerte : une machine restée
// cinq versions derrière en est privée sans que rien le dise, hors de la page Version
// d'Argonis. Le plan en fait un geste d'entretien, jamais urgent ni alerté : « Argonis a
// 5 versions de retard sur xenos et 4 sur nexus : … », avec la commande, machine par machine.
//
// Ce que le geste sait vient du collecteur, seul à joindre GitHub et à connaître sa propre
// configuration : la dernière version publiée (MetaUpdateLatest), les versions du serveur et
// ce que chacune apporte (MetaArgonisReleases), la version qui tourne, depuis quand, et si
// elle s'installe seule (MetaArgonisSelf). Les secondaires disent leur version à chaque envoi.
//
// Rien n'est dit tant que la mise à jour automatique s'en charge : sur le principal quand
// elle est active, que la version est parue depuis moins d'un jour et qu'elle n'a pas échoué ;
// sur un secondaire qui suit son principal tant qu'il a eu le temps de le rattraper.

// ActArgonis : mettre Argonis à jour sur les machines en retard.
const ActArgonis = "argonis"

// Clés de meta du geste.
const (
	MetaArgonisReleases = "argonis_releases" // JSON : versions publiées du serveur et ce qu'elles apportent
	MetaArgonisSelf     = "argonis_self"     // JSON : version du collecteur, depuis quand, installation automatique
)

// autoGrace : une version parue depuis moins longtemps que cela, sur un principal qui
// s'installe seul, n'est pas un retard (la vérification passe toutes les heures).
const autoGrace = 24 * time.Hour

// argonisReleases : ce que MetaArgonisReleases garde. Complete : la liste remonte jusqu'à la
// première version publiée ; sinon un retard plus ancien que sa dernière entrée est « au moins ».
type argonisReleases struct {
	Releases []update.Published `json:"releases"`
	Complete bool               `json:"complete,omitempty"`
}

// ArgonisSelf : ce que le collecteur dit de lui-même.
type ArgonisSelf struct {
	Version string    `json:"version"`
	Since   time.Time `json:"since"` // première fois que le collecteur a tourné sur cette version
	Auto    bool      `json:"auto,omitempty"`
}

// SetArgonisReleases enregistre les versions publiées du serveur, la plus récente d'abord.
func (s *Store) SetArgonisReleases(ctx context.Context, rels []update.Published, complete bool) error {
	b, _ := json.Marshal(argonisReleases{Releases: rels, Complete: complete}) // types sûrs : aucune erreur possible
	return s.SetMeta(ctx, MetaArgonisReleases, string(b))
}

// NoteArgonisRelease ajoute une version à la liste gardée si elle y manque (la liste n'a pas
// pu être relue) : sa date garde le délai laissé à l'installation automatique.
func (s *Store) NoteArgonisRelease(ctx context.Context, rel update.Published) error {
	rels := s.storedReleases(ctx)
	if !update.Official(rel.Tag) || slices.ContainsFunc(rels.Releases, func(r update.Published) bool { return r.Tag == rel.Tag }) {
		return nil
	}
	return s.SetArgonisReleases(ctx, append([]update.Published{rel}, rels.Releases...), rels.Complete)
}

// NoteArgonisSelf enregistre la version du collecteur et son installation automatique. La date
// ne change qu'avec la version : elle dit depuis quand les secondaires auraient dû la suivre.
func (s *Store) NoteArgonisSelf(ctx context.Context, version string, auto bool, now time.Time) error {
	old := s.argonisSelf(ctx)
	if old.Version == version && old.Auto == auto {
		return nil
	}
	self := ArgonisSelf{Version: version, Since: now.UTC().Truncate(time.Second), Auto: auto}
	if old.Version == version {
		self.Since = old.Since
	}
	b, err := json.Marshal(self)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, MetaArgonisSelf, string(b))
}

func (s *Store) storedReleases(ctx context.Context) argonisReleases {
	var rels argonisReleases
	if raw, _ := s.Meta(ctx, MetaArgonisReleases); raw != "" {
		_ = json.Unmarshal([]byte(raw), &rels)
	}
	return rels
}

func (s *Store) argonisSelf(ctx context.Context) ArgonisSelf {
	var self ArgonisSelf
	if raw, _ := s.Meta(ctx, MetaArgonisSelf); raw != "" {
		_ = json.Unmarshal([]byte(raw), &self)
	}
	return self
}

// ArgonisLag : une machine dont Argonis n'est pas à jour.
type ArgonisLag struct {
	Name    string
	Version string
	Behind  int  // versions publiées de retard
	AtLeast bool // le retard remonte avant les versions connues : « au moins » Behind
	Primary bool
	// AutoFailed : la mise à jour automatique du principal a échoué (son message).
	AutoFailed string
	// Follows : secondaire à la version du principal, qu'il suivra une fois celui-ci à jour.
	Follows bool
	// NotFollowing : secondaire resté derrière son principal plus longtemps qu'il ne lui en
	// faut pour le suivre (suivi coupé, ou sa mise à jour échoue).
	NotFollowing   bool
	PrimaryVersion string // NotFollowing : la version du principal
}

// BehindText : « 5 versions de retard », « au moins 8 versions de retard ».
func (l ArgonisLag) BehindText() string {
	n := max(l.Behind, 1)
	t := strconv.Itoa(n) + " version"
	if n > 1 {
		t += "s"
	}
	if l.AtLeast {
		t = "au moins " + t
	}
	return t + " de retard"
}

// ArgonisState : les machines en retard sur la dernière version publiée, et ce qu'apportent les
// versions qui leur manquent (la plus récente d'abord).
type ArgonisState struct {
	Latest   string
	Lags     []ArgonisLag
	Missing  []update.Published
	AutoSoon bool // le principal s'installera seul la dernière version : rien à dire de lui
}

// ArgonisLagging lit l'état de la flotte : machines en retard sur la dernière version publiée.
func (s *Store) ArgonisLagging(ctx context.Context, now time.Time) (ArgonisState, error) {
	nodes, err := s.Nodes(ctx)
	if err != nil {
		return ArgonisState{}, err
	}
	in := lagInput{nodes: nodes, self: s.argonisSelf(ctx)}
	in.latest, _ = s.Meta(ctx, MetaUpdateLatest)
	in.rels = s.storedReleases(ctx)
	if tried, _ := s.Meta(ctx, MetaUpdateAuto); tried == in.latest {
		if state, msg := s.UpdateState(ctx); state == "error" {
			in.autoErr = cmp.Or(msg, "échec sans message")
		}
	}
	return argonisLag(in, now), nil
}

type lagInput struct {
	nodes   []Node
	self    ArgonisSelf
	latest  string
	rels    argonisReleases
	autoErr string // la mise à jour automatique vers latest a échoué
}

// argonisLag calcule le retard de chaque machine.
func argonisLag(in lagInput, now time.Time) ArgonisState {
	st := ArgonisState{Latest: in.latest}
	if !update.Official(in.latest) {
		return st
	}
	primary := primaryNode(in.nodes)
	pv := cmp.Or(in.self.Version, primary.Version)
	pl, behind := in.primaryLag(primary.Name, pv, now)
	switch {
	case behind && pl == nil:
		st.AutoSoon = true
	case pl != nil:
		st.Lags = append(st.Lags, *pl)
	}
	for _, n := range in.nodes {
		if l, ok := in.secondaryLag(n, pv, pl != nil, st.AutoSoon, now); ok {
			st.Lags = append(st.Lags, l)
		}
	}
	slices.SortStableFunc(st.Lags, func(a, b ArgonisLag) int {
		return cmp.Or(boolCmp(b.Primary, a.Primary), cmp.Compare(b.Behind, a.Behind), cmp.Compare(a.Name, b.Name))
	})
	st.Missing = in.missing(st.Lags)
	return st
}

// primaryLag : le retard du principal (nil : à jour, ou sa mise à jour automatique s'en charge ;
// behind dit alors s'il est derrière).
func (in lagInput) primaryLag(name, pv string, now time.Time) (lag *ArgonisLag, behind bool) {
	if name == "" || !update.Official(pv) || !update.Newer(pv, in.latest) {
		return nil, false
	}
	published := releaseDate(in.rels.Releases, in.latest)
	if in.self.Auto && in.autoErr == "" && !published.IsZero() && now.Sub(published) < autoGrace {
		return nil, true
	}
	l := in.lag(name, pv)
	l.Primary = true
	if in.self.Auto {
		l.AutoFailed = in.autoErr
	}
	return &l, true
}

// secondaryLag : le retard d'un secondaire, s'il faut le dire. primaryLate : le principal est
// lui-même en retard (dit) ; autoSoon : il s'installera seul la dernière version.
func (in lagInput) secondaryLag(n Node, pv string, primaryLate, autoSoon bool, now time.Time) (ArgonisLag, bool) {
	if n.Role != RoleSecondary || n.Revoked || n.Silent(now) || !update.Official(n.Version) || !update.Newer(n.Version, in.latest) {
		return ArgonisLag{}, false
	}
	l := in.lag(n.Name, n.Version)
	if !update.Official(pv) || !update.Newer(n.Version, pv) {
		// À la version du principal (ou devant) : il le suivra, sauf si le principal s'installe seul.
		l.Follows = true
		return l, !autoSoon
	}
	// Derrière son principal : il le suit après son prochain envoi réussi. Passé deux intervalles
	// (et au moins une heure et demie), il ne le suit pas.
	grace := max(2*n.Interval, time.Hour) + 30*time.Minute
	if !in.self.Since.IsZero() && now.Sub(in.self.Since) >= grace {
		l.NotFollowing, l.PrimaryVersion = true, pv
		return l, true
	}
	// Il rattrape le principal : rien à dire, sauf si le principal reste lui-même en retard.
	return l, primaryLate && !autoSoon
}

// missing : les versions publiées qui manquent à la plus ancienne des machines en retard.
func (in lagInput) missing(lags []ArgonisLag) []update.Published {
	if len(lags) == 0 {
		return nil
	}
	oldest := lags[0].Version
	for _, l := range lags {
		if update.Newer(l.Version, oldest) {
			oldest = l.Version
		}
	}
	var out []update.Published
	for _, r := range in.rels.Releases {
		if update.Newer(oldest, r.Tag) && !update.Newer(in.latest, r.Tag) {
			out = append(out, r)
		}
	}
	return out
}

// lag : le retard d'une version sur la dernière, compté sur les versions publiées connues.
func (in lagInput) lag(name, version string) ArgonisLag {
	l := ArgonisLag{Name: name, Version: version}
	rels := in.rels.Releases
	for _, r := range rels {
		if update.Newer(version, r.Tag) && !update.Newer(in.latest, r.Tag) {
			l.Behind++
		}
	}
	// La liste s'arrête avant cette version : le retard est plus grand que ce qu'elle compte.
	if !in.rels.Complete && (len(rels) == 0 || update.Newer(version, rels[len(rels)-1].Tag)) {
		l.AtLeast = true
	}
	if l.Behind == 0 {
		l.Behind, l.AtLeast = 1, true // la dernière est plus récente, sans liste pour compter
	}
	return l
}

// primaryNode : la ligne du principal parmi les machines qu'il inventorie lui-même (l'hôte et
// ses instances « hôte.… ») : celle dont aucune autre n'est le préfixe, la plus récemment vue.
func primaryNode(nodes []Node) Node {
	var best Node
	for _, n := range nodes {
		if n.Role != RolePrimary {
			continue
		}
		root := !slices.ContainsFunc(nodes, func(o Node) bool {
			return o.Role == RolePrimary && o.Name != n.Name && strings.HasPrefix(n.Name, o.Name+".")
		})
		if root && (best.Name == "" || n.LastSeen.After(best.LastSeen)) {
			best = n
		}
	}
	return best
}

func releaseDate(rels []update.Published, tag string) time.Time {
	for _, r := range rels {
		if r.Tag == tag {
			return ParseTime(r.Date)
		}
	}
	return time.Time{}
}

// argonisMaxNamed : les machines nommées dans le titre ; les suivantes sont comptées.
const argonisMaxNamed = 3

// argonisActions ajoute au plan le geste « Argonis en retard », pour les machines dont l'hôte
// est dans l'instantané (celui d'un dossier ne parle que des siennes).
func (s *Store) argonisActions(ctx context.Context, sn *snapshot, plan *ActionPlan, decisions map[string]decisionRow, now time.Time) error {
	st, err := s.ArgonisLagging(ctx, now)
	if err != nil || len(st.Lags) == 0 {
		return err
	}
	a, ok := argonisAction(st, sn)
	if !ok {
		return nil
	}
	if d, ok := decisions[a.ID]; ok && a.applyDecision(d, now) {
		plan.Decided++
	}
	plan.Actions = append(plan.Actions, a)
	return nil
}

// argonisAction construit le geste ; faux si aucune machine en retard n'a son hôte ici.
func argonisAction(st ArgonisState, sn *snapshot) (Action, bool) {
	a := Action{ID: ActArgonis + "|" + st.Latest, Kind: ActArgonis, Command: "sudo argonis update"}
	var lags []ArgonisLag
	for _, l := range st.Lags {
		k := slices.IndexFunc(sn.targets, func(t TargetSummary) bool { return t.Kind == KindHost && t.Node == l.Name })
		if k < 0 {
			continue
		}
		t := &sn.targets[k]
		lags = append(lags, l)
		a.Targets = append(a.Targets, ActionTarget{ID: t.ID, Name: t.Name, Node: t.Node})
		if a.Project == "" {
			a.Project = l.Name
		} else {
			a.memberProjects = append(a.memberProjects, l.Name)
		}
	}
	if len(lags) == 0 {
		return a, false
	}
	a.Title = argonisTitle(lags, st.Missing)
	a.Steps = argonisSteps(st, lags)
	return a, true
}

// argonisTitle : « Argonis a 5 versions de retard sur xenos et 4 sur nexus : … ».
func argonisTitle(lags []ArgonisLag, missing []update.Published) string {
	t := "Argonis a " + lagParts(lags)
	if p := titlePhrase(missing); p != "" {
		t += " : " + lowerFirst(p)
		if len(missing) > 1 {
			t += ", et plus"
		}
	}
	return t
}

// titlePhrase : ce que le titre dit des versions manquantes, la plus récente d'abord. Une
// nouveauté qui commence par sa zone (« Chart Helm : … ») ne parle qu'à qui s'en sert et
// ferait deux « : » : la plus récente qui n'en a pas, sinon rien (les étapes les disent toutes).
func titlePhrase(missing []update.Published) string {
	for _, r := range missing {
		if r.Headline != "" && !strings.Contains(r.Headline, " : ") {
			return r.Headline
		}
	}
	return ""
}

// lagParts : « 5 versions de retard sur xenos et 4 sur nexus (et 2 autres machines) ».
func lagParts(lags []ArgonisLag) string {
	parts := make([]string, 0, argonisMaxNamed)
	for i, l := range lags[:min(len(lags), argonisMaxNamed)] {
		if i == 0 {
			parts = append(parts, l.BehindText()+" sur "+l.Name)
			continue
		}
		n := strconv.Itoa(max(l.Behind, 1))
		if l.AtLeast {
			n = "au moins " + n
		}
		parts = append(parts, n+" sur "+l.Name)
	}
	t := joinFr(parts)
	if more := len(lags) - argonisMaxNamed; more > 0 {
		t += fmt.Sprintf(" (et %d autres machines)", more)
	}
	return t
}

// argonisSteps : ce que les versions apportent, puis la commande, machine par machine.
func argonisSteps(st ArgonisState, lags []ArgonisLag) []string {
	steps := make([]string, 0, len(lags)+3)
	if len(st.Missing) > 0 {
		var news []string
		for i, r := range st.Missing {
			if i == 4 {
				news = append(news, fmt.Sprintf("et %d autres", len(st.Missing)-i))
				break
			}
			if r.Headline != "" {
				news = append(news, r.Tag+" : "+lowerFirst(r.Headline))
			} else {
				news = append(news, r.Tag)
			}
		}
		steps = append(steps, "Ce que ces versions apportent : "+strings.Join(news, " ; ")+". Le détail est dans Réglages › Version d'Argonis.")
	}
	for _, l := range lags {
		on := "Sur " + l.Name + " (" + l.Version + ")"
		switch {
		case l.Primary && l.AutoFailed != "":
			steps = append(steps, on+", le principal : sa mise à jour automatique vers "+st.Latest+" a échoué ("+l.AutoFailed+"). Lancer sudo argonis update, ou le bouton Mettre à jour de Réglages › Version d'Argonis.")
		case l.Primary:
			steps = append(steps, on+", le principal : sudo argonis update, ou le bouton Mettre à jour de Réglages › Version d'Argonis.")
		case l.NotFollowing:
			steps = append(steps, on+" : il ne suit pas le principal, en "+l.PrimaryVersion+" (suivi coupé par ARGONIS_FOLLOW_PRIMARY=false, ou sa mise à jour échoue : journalctl -u argonis-secondary). Lancer sudo argonis update sur la machine, ou Mettre à jour dans Réglages › Machines.")
		case l.Follows:
			steps = append(steps, on+" : il suivra le principal une fois celui-ci à jour, ou tout de suite avec sudo argonis update sur la machine.")
		default:
			steps = append(steps, on+" : sudo argonis update sur la machine, ou Mettre à jour dans Réglages › Machines.")
		}
	}
	return steps
}

// joinFr : « a », « a et b », « a, b et c ».
func joinFr(parts []string) string {
	if len(parts) <= 1 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " et " + parts[len(parts)-1]
}

// lowerFirst met la première lettre en minuscule, sauf pour un sigle ou un nom (« PostgreSQL »).
func lowerFirst(s string) string {
	r := []rune(s)
	if len(r) < 2 || r[1] >= 'A' && r[1] <= 'Z' {
		return s
	}
	return strings.ToLower(string(r[:1])) + string(r[1:])
}
