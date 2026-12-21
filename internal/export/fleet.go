package export

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// État de la flotte en Markdown : de quoi coller dans un ticket ce que la flotte (ou un
// dossier) demande aujourd'hui. Des dates absolues (un ticket se relit plus tard), les gestes
// plutôt que les failles, et un lien vers le dashboard.

// FormatMarkdown : l'état de la flotte, pas la liste des constats.
const FormatMarkdown = "md"

// maxListed : gestes nommés ; les suivants sont comptés.
const maxListed = 25

// FleetState : ce que dit l'état de la flotte, restreint au dossier et à l'étiquette du
// contexte (store.WithFolder, store.WithLabel).
type FleetState struct {
	Folder, Label string
	At            time.Time
	Link          string // adresse du dashboard ("" : pas de lien)
	Version       string
	Overview      store.Overview
	Plan          store.ActionPlan
	Machines      []store.Machine
	Folders       []FolderState // sans restriction et avec des dossiers : un résumé par dossier
}

// FolderState résume un dossier : ses cibles, ses gestes utiles et urgents.
type FolderState struct {
	Name                    string // "" : sans dossier
	Targets, Gestes, Urgent int
}

// LoadFleet lit l'état de la flotte du contexte.
func LoadFleet(ctx context.Context, st *store.Store, now time.Time) (FleetState, error) {
	s := FleetState{Folder: store.FolderScope(ctx), Label: store.LabelScope(ctx), At: now}
	var err error
	if s.Overview, err = st.Overview(ctx); err != nil {
		return s, err
	}
	if s.Plan, err = st.Actions(ctx, "", ""); err != nil {
		return s, err
	}
	if s.Machines, err = st.Machines(ctx, now); err != nil {
		return s, err
	}
	if s.Folder == "" && s.Label == "" {
		s.Folders = foldersOf(s.Overview.Targets, s.Plan.Actions)
	}
	return s, nil
}

// foldersOf : un résumé par dossier, « sans dossier » en dernier (nil sans aucun dossier).
func foldersOf(ts []store.TargetSummary, actions []store.Action) []FolderState {
	where := map[string]string{}
	by := map[string]*FolderState{}
	for _, t := range ts {
		where[t.ID] = t.Folder
		if by[t.Folder] == nil {
			by[t.Folder] = &FolderState{Name: t.Folder}
		}
		by[t.Folder].Targets++
	}
	if len(by) == 0 || (len(by) == 1 && by[""] != nil) {
		return nil
	}
	for i := range actions {
		if actions[i].Relevant > 0 {
			countIn(by, where, &actions[i])
		}
	}
	out := make([]FolderState, 0, len(by))
	for _, f := range by {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(a, b FolderState) int {
		return cmp.Or(cmp.Compare(boolRank(a.Name == ""), boolRank(b.Name == "")), cmp.Compare(b.Urgent, a.Urgent), cmp.Compare(b.Gestes, a.Gestes), strings.Compare(a.Name, b.Name))
	})
	return out
}

// countIn compte un geste une fois dans chaque dossier qu'il touche.
func countIn(by map[string]*FolderState, where map[string]string, a *store.Action) {
	seen := map[string]bool{}
	for _, t := range a.Targets {
		f, ok := where[t.ID]
		if !ok || seen[f] {
			continue
		}
		seen[f] = true
		by[f].Gestes++
		if a.Urgent {
			by[f].Urgent++
		}
	}
}

// WriteMarkdown écrit l'état de la flotte en Markdown.
func WriteMarkdown(w io.Writer, s FleetState) error {
	m := &mdWriter{w: w}
	m.header(s)
	m.machines(s.Machines)
	m.folders(s.Folders)
	m.todo(s.Plan)
	m.waiting(s.Plan)
	if s.Link != "" {
		m.printf("\n[Ouvrir dans Argonis](%s)\n", s.correctifs())
	}
	return m.err
}

// correctifs : le lien vers la page À faire, restreinte comme l'état.
func (s FleetState) correctifs() string {
	q := url.Values{}
	if s.Folder != "" {
		q.Set("dossier", s.Folder)
	}
	if s.Label != "" {
		q.Set("etiquette", s.Label)
	}
	link := strings.TrimRight(s.Link, "/") + "/correctifs"
	if len(q) > 0 {
		link += "?" + q.Encode()
	}
	return link
}

type mdWriter struct {
	w   io.Writer
	err error
}

func (m *mdWriter) printf(format string, a ...any) {
	if m.err == nil {
		_, m.err = fmt.Fprintf(m.w, format, a...)
	}
}

func (m *mdWriter) header(s FleetState) {
	title := "État de la flotte"
	if s.Folder != "" {
		title += " · dossier " + folderName(s.Folder)
	}
	if s.Label != "" {
		title += " · étiquette " + s.Label
	}
	m.printf("# %s\n\n_%s · Argonis %s_\n\n", md(title), s.At.Format("2006-01-02 15:04 MST"), md(cmp.Or(s.Version, "dev")))
	useful, urgent := s.Plan.Useful(), 0
	for _, a := range s.Plan.Actions {
		if a.Urgent && a.Relevant > 0 {
			urgent++
		}
	}
	switch {
	case urgent > 0:
		m.printf("**%s à faire, dont %d %s.**", count(useful, "geste", "gestes"), urgent, plural(urgent, "urgent", "urgents"))
	case useful > 0:
		m.printf("**%s à faire, aucun urgent.**", count(useful, "geste", "gestes"))
	default:
		m.printf("**Rien à faire.**")
	}
	ov := s.Overview
	m.printf(" %s sur %s ; %s, dont %d %s et %d %s.\n",
		count(len(ov.Targets), "cible", "cibles"), count(len(s.Machines), "machine", "machines"),
		count(ov.Relevant.Total(), "faille pertinente", "failles pertinentes"),
		ov.UrgentRelevant, plural(ov.UrgentRelevant, "urgente", "urgentes"), ov.Exploited, plural(ov.Exploited, "exploitée", "exploitées"))
}

func (m *mdWriter) machines(ms []store.Machine) {
	if len(ms) == 0 {
		return
	}
	m.printf("\n## Machines\n\n| Machine | Rôle | Dernière nouvelle | Gestes | Intrusion |\n|---|---|---|---|---|\n")
	for i := range ms {
		x := &ms[i]
		role := x.Role
		if x.Kube {
			role += " · nœud " + cmp.Or(strings.Join(x.Clusters, ", "), "de cluster")
		}
		m.printf("| %s | %s | %s | %s | %s |\n", md(x.Name), md(role), lastSeen(x), gestes(x.Gestes, x.Urgent), intrusion(x))
	}
}

func (m *mdWriter) folders(fs []FolderState) {
	if len(fs) == 0 {
		return
	}
	m.printf("\n## Dossiers\n\n| Dossier | Cibles | Gestes |\n|---|---|---|\n")
	for _, f := range fs {
		m.printf("| %s | %d | %s |\n", md(cmp.Or(f.Name, "sans dossier")), f.Targets, gestes(f.Gestes, f.Urgent))
	}
}

func (m *mdWriter) todo(p store.ActionPlan) {
	if p.Useful() == 0 {
		return
	}
	m.printf("\n## À faire\n\n")
	n := 0
	for i := range p.Actions {
		a := &p.Actions[i]
		if a.Relevant == 0 {
			continue
		}
		n++
		if n > maxListed {
			continue
		}
		done := "corrigée" // une atténuation contient les failles, elle ne les corrige pas
		if a.Kind == store.ActMitigate {
			done = "contenue"
		}
		item := fmt.Sprintf("%d. ", n)
		indent := strings.Repeat(" ", len(item)) // les lignes suivantes restent dans l'item (CommonMark)
		m.printf("%s%s%s — %s%s\n", item, map[bool]string{true: "**Urgent** — "}[a.Urgent], md(a.Title), count(a.Relevant, "faille "+done, "failles "+done+"s"), exploited(a.Exploited))
		if t := targets(a.Targets); t != "" {
			m.printf("%sCibles : %s.\n", indent, t)
		}
		if a.Command != "" && !strings.Contains(a.Command, "`") {
			m.printf("%s`%s`\n", indent, strings.ReplaceAll(a.Command, "\n", " ; "))
		}
	}
	if n > maxListed {
		m.printf("\n… et %s de plus, dans le dashboard.\n", count(n-maxListed, "geste", "gestes"))
	}
	if maint := len(p.Actions) - p.Useful(); maint > 0 {
		m.printf("\nEntretien : %s ne corrigent que des failles probablement hors d'atteinte.\n", count(maint, "geste", "gestes"))
	}
}

func (m *mdWriter) waiting(p store.ActionPlan) {
	if p.Waiting == 0 {
		return
	}
	m.printf("\n## En attente de l'éditeur\n\n%s sans correctif publié", count(p.Waiting, "faille", "failles"))
	if p.WaitingExploited > 0 {
		m.printf(", dont %d %s", p.WaitingExploited, plural(p.WaitingExploited, "exploitée", "exploitées"))
	}
	m.printf(" : rien à faire tant qu'il n'a pas livré.\n")
	if p.WaitingNever > 0 {
		paid := ""
		if p.WaitingNeverPaid {
			paid = ", hors support payant"
		}
		m.printf("\n%s n'en %s jamais : %s plus suivi par la sécurité%s (voir les gestes « Migrer »).\n",
			count(p.WaitingNever, "faille", "failles"), plural(p.WaitingNever, "aura", "auront"), plural(p.WaitingNever, "son système n'est", "leur système n'est"), paid)
	}
}

func lastSeen(x *store.Machine) string {
	switch {
	case x.Unwatched:
		return "**pas d'Argonis**, ses pods ne sont pas vus"
	case !x.Known:
		return "—"
	case x.LastSeen.IsZero():
		return "**jamais**"
	case x.Silent:
		return "**silencieuse** depuis " + x.LastSeen.Local().Format("2006-01-02 15:04")
	}
	return x.LastSeen.Local().Format("2006-01-02 15:04")
}

func gestes(n, urgent int) string {
	switch {
	case n == 0:
		return "rien à faire"
	case urgent > 0:
		return fmt.Sprintf("%d, dont **%d %s**", n, urgent, plural(urgent, "urgent", "urgents"))
	}
	return strconv.Itoa(n)
}

func intrusion(x *store.Machine) string {
	switch x.Intrusion {
	case store.StateWatch:
		return "**" + count(x.Signals, "signal", "signaux") + "**"
	case store.StateUnverified:
		return "non vérifiée"
	case store.StatePending:
		return "référence à valider"
	case store.StateMonitored:
		return "surveillée, éléments à relire"
	case store.StateHealthy:
		return "vérifiée"
	}
	return "—"
}

func exploited(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(", dont %d %s", n, plural(n, "exploitée", "exploitées"))
}

// targets : les cibles d'un geste, les premières nommées.
func targets(ts []store.ActionTarget) string {
	const shown = 5
	names := make([]string, 0, min(len(ts), shown))
	for i, t := range ts {
		if i == shown {
			break
		}
		names = append(names, md(cmp.Or(t.Name, t.ID))+" ("+md(t.Node)+")")
	}
	s := strings.Join(names, ", ")
	if len(ts) > shown {
		s += " et " + count(len(ts)-shown, "autre", "autres")
	}
	return s
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func folderName(f string) string {
	if f == store.NoFolder {
		return "(sans dossier)"
	}
	return f
}

func count(n int, one, many string) string { return fmt.Sprintf("%d %s", n, plural(n, one, many)) }

func plural(n int, one, many string) string {
	if n > 1 {
		return many
	}
	return one
}

// md neutralise un texte venu de la flotte (noms d'images, de projets) : ni tableau cassé ni
// mise en forme ou lien injectés.
var mdEscaper = strings.NewReplacer("\\", "\\\\", "|", "\\|", "\n", " ", "\r", " ", "*", "\\*", "_", "\\_", "`", "\\`",
	"[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "#", "\\#")

func md(s string) string { return mdEscaper.Replace(s) }
