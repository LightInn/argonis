package notify

import (
	"context"
	"fmt"
	"net/url"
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
	Fixed, New  int       // failles pertinentes disparues et apparues sur la semaine
	Urgent      []string  // gestes urgents, nommés
	Others      int       // autres gestes utiles
	Maintenance int       // gestes qui ne corrigent que des failles hors d'atteinte
	Unread      int       // cibles jamais lues : leurs failles sont inconnues, pas absentes
	Sources     []string  // sources non lues en entier (« Kubernetes du cluster prod »)
	Decided     int       // gestes décidés (en cours, reportés, risque accepté) : ni urgents ni à faire
	Waiting     int       // failles sans correctif publié : à l'éditeur de livrer
	WaitingKEV  int       // dont exploitées en vrai
	Never       int       // dont sur des systèmes en fin de support : aucun correctif ne viendra
	NeverPaid   bool      // l'un d'eux a encore un support payant (ELTS)
	Silent      []Silence // machines silencieuses
	Added       []string  // machines arrivées cette semaine
	Unverified  []string  // machines dont le contrôle d'intrusion ne prouve rien
	Signals     int       // signaux d'intrusion à examiner
	Checked     bool      // le contrôle d'intrusion est actif et a vérifié au moins une machine
	// Behind : machines où Argonis n'est pas à jour, avec leur retard (« srv-a (5 versions) »).
	// Jamais urgent : il ne rend pas la semaine moins calme, mais il se dit.
	Behind []string
	Link   string
	// Folder : rapport d'une destination réservée à ce dossier. Il ne parle que de ses cibles :
	// ni machines silencieuses ni intrusions, qui concernent toute la flotte.
	Folder string
	// Rebuild : les dépôts d'où sont construites les images que des gestes à faire (reconstruction,
	// fin de support) demandent de reconstruire ; le rapport d'un dossier les nomme.
	Rebuild []string
}

// Silence : une machine qui n'envoie plus son inventaire, et depuis quand (vide : jamais
// inventoriée).
type Silence struct{ Name, For string }

// reportListed : les gestes urgents nommés ; les suivants sont comptés. reportNames : les
// machines nommées sur la ligne des machines. Le rapport tient en dix lignes, lu sur un
// téléphone : TestReportFitsAPhone le vérifie sur la semaine la plus chargée.
const (
	reportListed = 3
	reportNames  = 3
	reportMax    = 10
)

// BuildReport lit l'état de la semaine qui finit à now. intrusion : le contrôle d'intrusion
// est actif ; coupé, ses anciens passages ne rendent aucune machine « non vérifiée ».
//
// Un contexte restreint à un dossier (store.WithFolder) donne le rapport de ce dossier.
func BuildReport(ctx context.Context, st *store.Store, now time.Time, link string, intrusion bool) (Report, error) {
	r := Report{From: now.AddDate(0, 0, -6), To: now, Link: link, Folder: store.FolderScope(ctx)}
	if r.Folder != "" {
		return folderReport(ctx, st, r)
	}
	stats, err := st.HistoryStats(ctx, store.WholeFleet, 7, now.Location())
	if err != nil {
		return r, err
	}
	r.Fixed, r.New = stats.Week.Resolved, stats.Week.New
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		return r, err
	}
	addPlan(&r, plan)
	nodes, err := st.Nodes(ctx, store.WholeFleet)
	if err != nil {
		return r, err
	}
	for _, nd := range nodes {
		switch {
		case nd.Silent(now) && nd.LastSeen.IsZero():
			r.Silent = append(r.Silent, Silence{Name: nd.Name})
		case nd.Silent(now):
			r.Silent = append(r.Silent, Silence{Name: nd.Name, For: roundDur(now.Sub(nd.LastSeen))})
		case nd.Role == store.RoleSecondary && !nd.Revoked && !nd.RegisteredAt.Before(r.From):
			r.Added = append(r.Added, nd.Name)
		}
	}
	lag, err := st.ArgonisLagging(ctx, now)
	if err != nil {
		return r, err
	}
	for _, l := range lag.Lags {
		r.Behind = append(r.Behind, l.Name+" ("+strings.TrimSuffix(l.BehindText(), " de retard")+")")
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
	r.Waiting, r.WaitingKEV, r.Never, r.NeverPaid = plan.Waiting, plan.WaitingExploited, plan.WaitingNever, plan.WaitingNeverPaid
	for _, a := range plan.Actions {
		if a.Kind == store.ActUnread {
			r.Unread += len(a.Targets)
			if s := a.Unread.Source; s != nil {
				r.Sources = append(r.Sources, s.Label())
			}
		}
		if !a.Decided() {
			addRebuild(r, &a)
		}
		switch {
		case a.Decided():
			r.Decided++
		case a.Urgent:
			title := a.Title
			if a.Project != "" && !strings.Contains(title, a.Project) {
				title += " (" + a.Project + ")"
			}
			r.Urgent = append(r.Urgent, title)
		case a.Relevant > 0 || a.ToCheck: // une exposition à vérifier est à faire, pas de l'entretien
			r.Others++
		default:
			r.Maintenance++
		}
	}
}

// addRebuild note les dépôts des images qu'un geste demande de reconstruire.
func addRebuild(r *Report, a *store.Action) {
	for i := range a.Builds {
		if b := &a.Builds[i]; b.Labeled && !slices.Contains(r.Rebuild, b.Repo) {
			r.Rebuild = append(r.Rebuild, b.Repo)
		}
	}
}

// rebuildLine : la ligne des dépôts à reconstruire, « À reconstruire par vous : dépôt X. » ou
// « dépôts X, Y +2 » sur plusieurs.
func (r Report) rebuildLine() string {
	if len(r.Rebuild) == 1 {
		return "À reconstruire par vous : dépôt " + r.Rebuild[0] + "."
	}
	return "À reconstruire par vous : dépôts " + names(r.Rebuild) + "."
}

func addIntrusions(ctx context.Context, r *Report, st *store.Store, now time.Time, on bool) error {
	ins, err := st.IntrusionNodes(ctx, store.WholeFleet)
	if err != nil {
		return err
	}
	if !on {
		ins = nil
	}
	r.Checked = len(ins) > 0
	for _, n := range ins {
		if n.Unverified(now) && !slices.ContainsFunc(r.Silent, func(s Silence) bool { return s.Name == n.Node }) {
			r.Unverified = append(r.Unverified, n.Node)
		}
	}
	sigs, err := st.IntrusionSignals(ctx, store.WholeFleet, "", false)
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

// Text met le rapport en forme, pour être lu sur un téléphone : dix lignes au plus, le
// verdict d'abord, des gestes et jamais des CVE.
//
//	ARGONIS · semaine du 15 déc. au 21 déc.
//	À faire : 2 gestes urgents, 3 autres.
//	• Mettre à jour l'image nginx (blog)
//	• Mettre à jour les paquets système de db1
//	Corrigé : 12 failles cette semaine (1 nouvelle).
//	Machines : vps2 muette depuis 3 j · 2 signaux d'intrusion à examiner.
//	Éditeur : 40 failles sans correctif publié (dont 1 exploitée).
//	https://argonis.exemple.fr/correctifs
func (r Report) Text() string {
	lines := []string{r.Title()}
	// Sans geste à faire, le verdict s'écrit de la même façon, calme ou non (machine muette,
	// signal d'intrusion) : l'entretien et les décisions viennent sur leur ligne.
	if len(r.Urgent) == 0 && r.Others == 0 {
		lines = append(lines, r.calmVerdict())
		if r.Maintenance > 0 {
			lines = append(lines, fmt.Sprintf("Entretien : %s, sans faille qui vous concerne.", plural(r.Maintenance, "geste")))
		}
		if r.Decided > 0 {
			lines = append(lines, "Décidé : "+r.decidedText()+".")
		}
	} else {
		lines = append(lines, r.todo()...)
	}
	// Le rapport d'un dossier dit à l'équipe ce qu'elle reconstruit, et dans quel dépôt.
	if r.Folder != "" && len(r.Rebuild) > 0 {
		lines = append(lines, r.rebuildLine())
	}
	lines = append(lines, r.fixedLine())
	// Le rapport d'un dossier ne parle que de ses cibles : les machines, silencieuses,
	// ajoutées ou contrôlées, sont l'affaire de toute la flotte.
	if r.Folder == "" && (!r.Quiet() || len(r.Added) > 0 || len(r.Behind) > 0) {
		lines = append(lines, "Machines : "+r.machines()+".")
	}
	if r.Waiting > 0 {
		lines = append(lines, r.waitingLine())
	}
	if r.Link != "" {
		lines = append(lines, r.todoLink())
	}
	return strings.Join(lines, "\n")
}

// todoLink : la page À faire, ouverte sur le dossier du rapport quand il en a un.
func (r Report) todoLink() string {
	l := strings.TrimRight(r.Link, "/") + "/correctifs"
	if r.Folder != "" {
		l += "?dossier=" + url.QueryEscape(r.Folder)
	}
	return l
}

// quietLine : la preuve que tout va bien. Celle d'un dossier ne dit rien des machines,
// qu'il ne vérifie pas.
func (r Report) quietLine() string {
	if r.Folder != "" {
		return "aucun geste en attente"
	}
	return r.machinesOK()
}

func (r Report) machinesOK() string {
	if r.Checked {
		return "toutes les machines répondent et sont vérifiées"
	}
	return "toutes les machines répondent"
}

func (r Report) fixedLine() string {
	l := "Corrigé : " + plural(r.Fixed, "faille") + " cette semaine"
	if r.Fixed == 0 {
		l = "Corrigé : rien cette semaine"
	}
	if r.New > 0 {
		l += fmt.Sprintf(" (%d nouvelle%s)", r.New, s(r.New))
	}
	return l + "."
}

// machines : ce qui a changé sur les machines, sur une ligne.
func (r Report) machines() string {
	var parts []string
	switch {
	case len(r.Silent) == 1 && r.Silent[0].For != "":
		parts = append(parts, r.Silent[0].Name+" muette depuis "+r.Silent[0].For)
	case len(r.Silent) == 1:
		parts = append(parts, r.Silent[0].Name+" jamais inventoriée")
	case len(r.Silent) > 1:
		ns := make([]string, len(r.Silent))
		for i, m := range r.Silent {
			ns[i] = m.Name
		}
		parts = append(parts, names(ns)+" muettes")
	}
	if len(r.Unverified) > 0 {
		parts = append(parts, names(r.Unverified)+" non vérifiée"+s(len(r.Unverified)))
	}
	if r.Signals > 0 {
		parts = append(parts, plural(r.Signals, "signal")+" d'intrusion à examiner")
	}
	if len(r.Added) > 0 {
		parts = append(parts, names(r.Added)+" ajoutée"+s(len(r.Added)))
	}
	if len(r.Behind) > 0 {
		parts = append(parts, "Argonis en retard sur "+names(r.Behind))
	}
	if len(parts) == 0 {
		return strings.TrimPrefix(r.machinesOK(), "toutes les machines ")
	}
	return strings.Join(parts, " · ")
}

// names : les premières, puis « +N » (« a, b, c +2 »).
func names(ns []string) string {
	if len(ns) <= reportNames {
		return strings.Join(ns, ", ")
	}
	return strings.Join(ns[:reportNames], ", ") + fmt.Sprintf(" +%d", len(ns)-reportNames)
}

// decidedText : « 2 gestes décidés (en cours, reportés ou acceptés) ».
func (r Report) decidedText() string {
	n := s(r.Decided)
	return fmt.Sprintf("%d geste%s décidé%s (en cours, reporté%s ou accepté%s)", r.Decided, n, n, n, n)
}

// todo : le verdict quand il y a des gestes à faire, puis les urgents nommés (les suivants
// comptés dans le verdict).
func (r Report) todo() []string {
	u := len(r.Urgent)
	var head string
	switch {
	case u > 0 && r.Others > 0:
		head = fmt.Sprintf("À faire : %d geste%s urgent%s, %d autre%s", u, s(u), s(u), r.Others, s(r.Others))
	case u > 0:
		head = fmt.Sprintf("À faire : %d geste%s urgent%s", u, s(u), s(u))
	default:
		head = "À faire : " + plural(r.Others, "geste") + ", rien d'urgent"
	}
	if r.Maintenance > 0 {
		head += fmt.Sprintf(" (et %d d'entretien)", r.Maintenance)
	}
	if r.Decided > 0 {
		head += " ; " + r.decidedText()
	}
	out := []string{head + "."}
	for i, t := range r.Urgent {
		if i == reportListed {
			break
		}
		out = append(out, "• "+Short(t, 80))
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

// waitingLine : « Éditeur : 12 failles sans correctif publié (dont 1 exploitée) ; 5 n'en auront
// jamais sur un système en fin de support ».
func (r Report) waitingLine() string {
	l := fmt.Sprintf("Éditeur : %s sans correctif publié", plural(r.Waiting, "faille"))
	if r.WaitingKEV > 0 {
		l += fmt.Sprintf(" (dont %d exploitée%s)", r.WaitingKEV, s(r.WaitingKEV))
	}
	if r.Never > 0 {
		l += fmt.Sprintf(" ; %d n'en aur%s jamais sur un système en fin de support", r.Never, map[bool]string{true: "a", false: "ont"}[r.Never == 1])
		if r.NeverPaid {
			l += " (hors support payant)"
		}
	}
	return l + "."
}

// sourcesVerb : « n'a pas été lu en entier », ou au pluriel.
func sourcesVerb(n int) string {
	if n > 1 {
		return "n'ont pas été lus en entier"
	}
	return "n'a pas été lu en entier"
}

// unreadText : « 1 cible non lue », « 3 cibles non lues ».
func unreadText(n int) string {
	if n > 1 {
		return fmt.Sprintf("%d cibles non lues", n)
	}
	return fmt.Sprintf("%d cible non lue", n)
}

// calmVerdict : le verdict d'une semaine calme. Une cible jamais lue n'est pas saine : tant
// qu'il y en a, il ne dit pas « rien à faire ».
func (r Report) calmVerdict() string {
	if len(r.Sources) > 0 {
		return "Rien à corriger dans ce qui a été lu, mais " + strings.Join(r.Sources, ", ") + " " + sourcesVerb(len(r.Sources)) + " : leurs failles sont inconnues."
	}
	if r.Unread > 0 {
		return "Rien à corriger dans ce qui a été lu : " + unreadText(r.Unread) + ", leurs failles sont inconnues."
	}
	if !r.Quiet() {
		return "Rien à faire : aucun geste en attente."
	}
	return "Rien à faire : " + r.quietLine() + "."
}
