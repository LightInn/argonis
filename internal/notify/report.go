package notify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Rapport de la semaine : un message, même quand tout va bien, qui tient en un écran. Il ne
// calcule rien : il lit le plan d'action, l'historique, les machines et les contrôles
// d'intrusion tels que le dashboard les montre. Son format est le sien : la première ligne
// n'est jamais « ARGONIS [score/10] », réservé aux alertes.

// Report est le contenu du rapport de la semaine.
type Report struct {
	From, To    time.Time
	Fixed, New  int      // failles pertinentes disparues et apparues sur la semaine
	Urgent      []string // gestes urgents, nommés
	Others      int      // autres gestes utiles
	Maintenance int      // gestes qui ne corrigent que des failles hors d'atteinte
	Waiting     int      // failles sans correctif publié : à l'éditeur de livrer
	WaitingKEV  int      // dont exploitées en vrai
	Silent      []string // machines silencieuses
	Unverified  []string // machines dont le contrôle d'intrusion ne prouve rien
	Signals     int      // signaux d'intrusion à examiner
	Checked     bool     // le contrôle d'intrusion est actif et a vérifié au moins une machine
	Link        string
	// Folder : rapport d'une destination réservée à ce dossier. Il ne parle que de ses cibles :
	// ni machines silencieuses ni intrusions, qui concernent toute la flotte.
	Folder string
}

// reportListed : les gestes urgents nommés ; les suivants sont comptés.
const reportListed = 5

// BuildReport lit l'état de la semaine qui finit à now. intrusion : le contrôle d'intrusion
// est actif ; coupé, ses anciens passages ne rendent aucune machine « non vérifiée ».
//
// Un contexte restreint à un dossier (store.WithFolder) donne le rapport de ce dossier.
func BuildReport(ctx context.Context, st *store.Store, now time.Time, link string, intrusion bool) (Report, error) {
	r := Report{From: now.AddDate(0, 0, -6), To: now, Link: link, Folder: store.FolderScope(ctx)}
	if r.Folder != "" {
		return folderReport(ctx, st, r)
	}
	stats, err := st.HistoryStats(ctx, 7, now.Location())
	if err != nil {
		return r, err
	}
	r.Fixed, r.New = stats.Week.Resolved, stats.Week.New
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		return r, err
	}
	addPlan(&r, plan)
	nodes, err := st.Nodes(ctx)
	if err != nil {
		return r, err
	}
	for _, nd := range nodes {
		if nd.Silent(now) {
			r.Silent = append(r.Silent, nd.Name)
		}
	}
	err = addIntrusions(ctx, &r, st, now, intrusion)
	return r, err
}

// folderReport : le rapport d'un dossier, sur ses seules cibles.
func folderReport(ctx context.Context, st *store.Store, r Report) (Report, error) {
	day0 := time.Date(r.From.Year(), r.From.Month(), r.From.Day(), 0, 0, 0, 0, r.From.Location())
	var err error
	if r.Fixed, r.New, err = st.FolderChanges(ctx, day0); err != nil {
		return r, err
	}
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		return r, err
	}
	addPlan(&r, plan)
	return r, nil
}

func addPlan(r *Report, plan store.ActionPlan) {
	r.Waiting, r.WaitingKEV = plan.Waiting, plan.WaitingExploited
	for _, a := range plan.Actions {
		switch {
		case a.Urgent:
			title := a.Title
			if a.Project != "" && !strings.Contains(title, a.Project) {
				title += " (" + a.Project + ")"
			}
			r.Urgent = append(r.Urgent, title)
		case a.Relevant > 0:
			r.Others++
		default:
			r.Maintenance++
		}
	}
}

func addIntrusions(ctx context.Context, r *Report, st *store.Store, now time.Time, on bool) error {
	ins, err := st.IntrusionNodes(ctx)
	if err != nil {
		return err
	}
	if !on {
		ins = nil
	}
	r.Checked = len(ins) > 0
	for _, n := range ins {
		if n.Unverified(now) && !slices.Contains(r.Silent, n.Node) {
			r.Unverified = append(r.Unverified, n.Node)
		}
	}
	sigs, err := st.IntrusionSignals(ctx, "", false)
	if err != nil {
		return err
	}
	for _, g := range sigs {
		if !g.Closed && (g.Status == store.StatusOpen || g.Status == "in_progress") {
			r.Signals++
		}
	}
	return nil
}

// Quiet : rien à faire, et tout est vérifié. C'est la preuve que tout va bien.
func (r Report) Quiet() bool {
	return len(r.Urgent) == 0 && r.Others == 0 && len(r.Silent) == 0 && len(r.Unverified) == 0 && r.Signals == 0
}

var months = []string{"janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."}

func day(t time.Time) string { return fmt.Sprintf("%d %s", t.Day(), months[t.Month()-1]) }

// Title : la première ligne du rapport.
func (r Report) Title() string {
	t := "ARGONIS · semaine du " + day(r.From) + " au " + day(r.To)
	if r.Folder != "" {
		t += " · dossier " + r.Folder
	}
	return t
}

// Text met le rapport en forme : un titre, quelques lignes, le lien.
//
//	ARGONIS · semaine du 14 déc. au 20 déc.
//	Rien à faire : aucun geste en attente, toutes les machines répondent et sont vérifiées.
//
// « et sont vérifiées » seulement quand le contrôle d'intrusion a vérifié les machines.
//
//	Cette semaine : 12 failles corrigées, 3 apparues.
//	40 failles attendent un correctif de l'éditeur.
//	https://argonis.exemple.fr/correctifs
func (r Report) Text() string {
	lines := []string{r.Title()}
	switch {
	case r.Quiet() && r.Folder != "":
		lines = append(lines, "Rien à faire : aucun geste en attente.")
	case r.Quiet():
		l := "Rien à faire : aucun geste en attente, toutes les machines répondent"
		if r.Checked {
			l += " et sont vérifiées"
		}
		lines = append(lines, l+".")
	}
	lines = append(lines, fmt.Sprintf("Cette semaine : %s corrigée%s, %s apparue%s.", plural(r.Fixed, "faille"), s(r.Fixed), plural(r.New, "faille"), s(r.New)))
	lines = append(lines, r.todo()...)
	if r.Waiting > 0 {
		l := fmt.Sprintf("Attend l'éditeur : %s sans correctif publié", plural(r.Waiting, "faille"))
		if r.WaitingKEV > 0 {
			l += fmt.Sprintf(" (dont %d exploitée%s)", r.WaitingKEV, s(r.WaitingKEV))
		}
		lines = append(lines, l+".")
	}
	if len(r.Silent) > 0 {
		lines = append(lines, "Machines silencieuses : "+strings.Join(r.Silent, ", ")+".")
	}
	if len(r.Unverified) > 0 {
		lines = append(lines, "Contrôle d'intrusion non vérifié : "+strings.Join(r.Unverified, ", ")+".")
	}
	if r.Signals > 0 {
		lines = append(lines, fmt.Sprintf("Intrusion : %s à examiner.", plural(r.Signals, "signal")))
	}
	if r.Link != "" {
		lines = append(lines, strings.TrimRight(r.Link, "/")+"/correctifs")
	}
	return strings.Join(lines, "\n")
}

// todo : les gestes, les urgents nommés, le reste compté.
func (r Report) todo() []string {
	n := len(r.Urgent) + r.Others
	if n == 0 {
		if r.Maintenance > 0 {
			return []string{fmt.Sprintf("Entretien : %s, sans faille qui vous concerne.", plural(r.Maintenance, "geste"))}
		}
		return nil
	}
	head := "À faire : " + plural(n, "geste")
	if len(r.Urgent) > 0 {
		head += fmt.Sprintf(", dont %d urgent%s", len(r.Urgent), s(len(r.Urgent)))
	}
	if r.Maintenance > 0 {
		head += fmt.Sprintf(" (et %d d'entretien)", r.Maintenance)
	}
	out := []string{head + "."}
	for i, t := range r.Urgent {
		if i == reportListed {
			out = append(out, fmt.Sprintf("+ %d autre%s urgent%s", len(r.Urgent)-i, s(len(r.Urgent)-i), s(len(r.Urgent)-i)))
			break
		}
		out = append(out, "- "+Short(t, 120))
	}
	return out
}

func s(n int) string {
	if n > 1 {
		return "s"
	}
	return ""
}

func plural(n int, word string) string {
	if n > 1 {
		if word == "signal" {
			return fmt.Sprintf("%d signaux", n)
		}
		return fmt.Sprintf("%d %ss", n, word)
	}
	return fmt.Sprintf("%d %s", n, word)
}

// SendReport envoie le rapport à une destination.
func (n *Notifier) SendReport(ctx context.Context, h Hook, r Report) error {
	return n.Sender.Send(ctx, h, Alert{Title: r.Title(), Report: r.Text(), Link: r.Link})
}
