package notify

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Event est une alerte qui n'est pas une faille : machine silencieuse ou revenue,
// pré-annonce d'une faille. Même format que les failles :
//
//	ARGONIS [!] #SILENCE - hote.vm1
//	Rien reçu depuis 3 h (attendu toutes les 1 h) : ses failles ne sont plus à jour.
//	https://dashboard/parametres?tab=cluster (silencieuse)
type Event struct {
	Tag     string // SILENCE, RETOUR, PREANNONCE…
	Subject string // machine, projet ou paquet concerné
	Summary string
	Link    string
	Status  string
	Urgent  bool
	// Max : priorité la plus haute (ntfy 5), celle d'une faille urgente : une intrusion qui
	// donne la main sur la machine (clé SSH sur root, nouveau compte, signal critique).
	Max bool
}

// Header renvoie la première ligne de l'événement.
func (e Event) Header() string { return fmt.Sprintf("ARGONIS [!] #%s - %s", e.Tag, e.Subject) }

// Body renvoie le résumé, puis le lien et le statut.
func (e Event) Body() string {
	link := e.Link
	if link == "" {
		link = "-"
	}
	return Short(e.Summary, eventSummaryMax) + "\n" + link + " (" + e.Status + ")"
}

func (a Alert) ntfyEvents() []ntfyMsg {
	out := make([]ntfyMsg, 0, len(a.Events))
	for _, e := range a.Events {
		pr := "default"
		switch {
		case e.Max:
			pr = "urgent"
		case e.Urgent:
			pr = "high"
		}
		out = append(out, ntfyMsg{body: e.Body(), headers: map[string]string{"Title": e.Header(), "Tags": "rotating_light", "Priority": pr, "Click": e.Link}})
	}
	return out
}

// Broadcast envoie des événements de la flotte (machine silencieuse, veille, intrusion)
// aux destinations générales : une destination réservée à un dossier (celui d'un client)
// ne doit pas recevoir ce qui se passe chez les autres.
func (n *Notifier) Broadcast(ctx context.Context, events []Event) error {
	hooks := n.General()
	if len(events) == 0 || len(hooks) == 0 {
		return nil
	}
	var errs []string
	for _, h := range hooks {
		if err := n.Sender.Send(ctx, h, Alert{Events: events, Link: n.Link}); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("alertes non envoyées : %s", strings.Join(errs, " ; "))
	}
	return nil
}

// Machines signale une fois chaque machine qui se tait (plus d'inventaire dans les
// délais), puis son retour. Appelée à chaque tour du collecteur : sans changement, rien
// n'est envoyé.
func (n *Notifier) Machines(ctx context.Context, now time.Time) error {
	if len(n.Hooks) == 0 {
		return nil
	}
	nodes, err := n.Store.Nodes(ctx, store.WholeFleet)
	if err != nil {
		return err
	}
	known, err := n.Store.SilentNodes(ctx)
	if err != nil {
		return err
	}
	link := ""
	if n.Link != "" {
		link = strings.TrimRight(n.Link, "/") + "/parametres?tab=cluster"
	}
	var events []Event
	var silenced, back []string
	seen := map[string]bool{}
	for _, nd := range nodes {
		seen[nd.Name] = true
		_, was := known[nd.Name]
		switch silent := nd.Silent(now); {
		case silent && !was:
			events = append(events, Event{Tag: "SILENCE", Subject: nd.Name, Summary: silenceSummary(nd, now), Link: link, Status: "silencieuse", Urgent: true})
			silenced = append(silenced, nd.Name)
		case !silent && was:
			events = append(events, Event{Tag: "RETOUR", Subject: nd.Name, Summary: "La machine envoie de nouveau son inventaire.", Link: link, Status: "revenue"})
			back = append(back, nd.Name)
		}
	}
	for name := range known {
		if !seen[name] { // machine retirée ou révoquée entre-temps
			back = append(back, name)
		}
	}
	if err := n.Broadcast(ctx, events); err != nil {
		return err // réessayé au tour suivant : rien n'est noté
	}
	return n.Store.SetSilentNodes(ctx, silenced, back, now)
}

// silenceSummary dit depuis quand la machine se tait, et à quel rythme elle devait parler, puis
// la raison signalée par la machine, sinon ce que le principal en sait. Le message s'arrête à
// la fin d'une phrase, jamais au milieu (« … ») : la page Machines, au bout du lien, dit le reste.
func silenceSummary(nd store.Node, now time.Time) string {
	since := "Rien reçu depuis l'enregistrement"
	if !nd.LastSeen.IsZero() {
		since = "Rien reçu depuis " + roundDur(now.Sub(nd.LastSeen))
	}
	if nd.Interval > 0 {
		since += " (attendu toutes les " + roundDur(nd.Interval) + ")"
	}
	out := since + " : ses failles ne sont plus à jour."
	for _, s := range sentences(cmp.Or(nd.LastError, nd.SilenceHint(now))) {
		if len([]rune(out))+1+len([]rune(s)) > eventSummaryMax {
			break
		}
		out += " " + s
	}
	return out
}

// eventSummaryMax : la longueur d'un résumé d'événement (Event.Body coupe au-delà).
const eventSummaryMax = 160

// sentences découpe un texte en phrases (un point suivi d'une espace, ou le dernier) : « v0.10.0 »
// ou « journalctl -u argonis-secondary » restent entiers.
func sentences(s string) []string {
	var out []string
	for s = strings.TrimSpace(s); s != ""; {
		i := strings.Index(s, ". ")
		if i < 0 {
			return append(out, s)
		}
		out = append(out, s[:i+1])
		s = strings.TrimSpace(s[i+2:])
	}
	return out
}

func roundDur(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d j", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%d h", int(d.Hours()))
	default:
		return fmt.Sprintf("%d min", max(1, int(d.Minutes())))
	}
}

// Announcements signale les pré-annonces de la veille qui citent un paquet ou une image
// de l'inventaire, une seule fois chacune.
func (n *Notifier) Announcements(ctx context.Context) error {
	if len(n.Hooks) == 0 {
		return nil
	}
	as, err := n.Store.UnnotifiedAnnouncements(ctx)
	if err != nil || len(as) == 0 {
		return err
	}
	events := make([]Event, 0, len(as))
	ids := make([]string, 0, len(as))
	for _, a := range as {
		summary := a.Title
		if a.Summary != "" {
			summary += " — " + a.Summary
		}
		link := a.Link
		if link == "" && n.Link != "" {
			link = strings.TrimRight(n.Link, "/") + "/veille"
		}
		events = append(events, Event{Tag: "PREANNONCE", Subject: strings.Join(a.Matches, ", "), Summary: summary, Link: link, Status: "pré-annonce"})
		ids = append(ids, a.ID)
	}
	if err := n.Broadcast(ctx, events); err != nil {
		return err
	}
	return n.Store.MarkAnnouncementsNotified(ctx, ids)
}

// Access signale les événements du journal des accès qui le demandent : passkey ajoutée,
// connexion depuis une adresse jamais vue. Appelée à chaque tour du collecteur : sans
// événement, une seule lecture et aucune écriture. Un événement de plus d'une heure (resté en
// attente faute de destination) est marqué sans être envoyé : pas de rafale périmée le jour
// où une destination est ajoutée.
func (n *Notifier) Access(ctx context.Context) error {
	evs, err := n.Store.UnalertedAccess(ctx)
	if err != nil || len(evs) == 0 {
		return err
	}
	link := ""
	if n.Link != "" {
		link = strings.TrimRight(n.Link, "/") + "/parametres?tab=acces"
	}
	events := make([]Event, 0, len(evs))
	ids := make([]int64, 0, len(evs))
	for _, e := range evs {
		ids = append(ids, e.ID)
		if time.Since(e.At) > accessFresh {
			continue // en attente pendant qu'il n'y avait aucune destination : trop tard pour alerter
		}
		events = append(events, accessEvent(e, link))
	}
	if err := n.Broadcast(ctx, events); err != nil {
		return err
	}
	return n.Store.MarkAccessAlerted(ctx, ids)
}

// accessFresh : au-delà, un événement d'accès n'est plus signalé (il reste au journal).
const accessFresh = time.Hour

// accessEvent met un événement d'accès au format des alertes.
func accessEvent(e store.AccessEvent, link string) Event {
	who := e.Who
	if who == "" {
		who = "mot de passe"
	} else {
		who = "passkey « " + who + " »"
	}
	if e.Role == store.RoleReader {
		who += " (lecture seule)"
	}
	if e.Alert == store.AlertNewPasskey {
		return Event{
			Tag: "ACCES", Subject: "nouvelle passkey", Urgent: true, Link: link, Status: "à vérifier",
			Summary: fmt.Sprintf("%s ajoutée depuis %s. Si ce n'est pas vous, révoquez-la (Réglages › Accès, ou sudo argonis passkey revoke).", strings.ToUpper(who[:1])+who[1:], e.Addr),
		}
	}
	return Event{
		Tag: "ACCES", Subject: "adresse nouvelle", Link: link, Status: "à vérifier",
		Summary: fmt.Sprintf("Connexion au dashboard depuis %s, jamais vue jusqu'ici (%s). Si ce n'est pas vous, fermez la session et révoquez la passkey.", e.Addr, who),
	}
}
