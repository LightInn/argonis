package web

import (
	"cmp"
	"strings"
	"unicode/utf8"

	"github.com/LightInn/argonis/internal/store"
)

// intrusionSum : les signaux d'intrusion de l'aperçu en une seule ligne quand plusieurs
// machines en ont (sur un téléphone, une ligne par machine répétait la même phrase et le même
// lien).
type intrusionSum struct {
	Nodes         string // « principal et node1 », « a, b et c »
	Active, Grave int
}

// sumIntrusions : la somme des lignes d'intrusion (Nodes vide : une seule machine, sa ligne suffit).
func sumIntrusions(as []intrusionAlert) intrusionSum {
	var s intrusionSum
	if len(as) < 2 {
		return s
	}
	names := make([]string, len(as))
	for i, a := range as {
		names[i] = a.Node
		s.Active += a.Active
		s.Grave += a.Grave
	}
	last := len(names) - 1
	s.Nodes = strings.Join(names[:last], ", ") + " et " + names[last]
	return s
}

// breach : le signal d'intrusion qui prend le titre de l'aperçu (les signaux arrivent du plus
// grave au moins grave, les plus récents d'abord).
type breach struct {
	ID     int64
	Title  string // « Une clé SSH inconnue sur root de srv1 »
	Detail string // ce qui le distingue (« compte root, ssh-ed25519, x@kali »), sinon son constat
	More   int    // autres signaux critiques ou hauts encore ouverts
}

// Gravités et contrôle repris ici.
const (
	sevCritical   = "critique"
	sevHigh       = "haute"
	checkAccounts = "comptes"
)

// grave : une gravité qui prend la tête de l'aperçu (critique ou haute).
func grave(sev string) bool { return sev == sevCritical || sev == sevHigh }

// breaches : les signaux critiques ou hauts encore ouverts (personne ne s'en occupe).
func breaches(sigs []store.IntrusionSignal) []store.IntrusionSignal {
	var out []store.IntrusionSignal
	for _, g := range sigs {
		if !g.Closed && g.Status == store.StatusOpen && grave(g.Severity) {
			out = append(out, g)
		}
	}
	return out
}

// topBreach : le plus grave d'entre eux (ils arrivent du plus grave au moins grave, les plus
// récents d'abord), nil s'il n'y en a pas.
func topBreach(sigs []store.IntrusionSignal) *breach {
	bs := breaches(sigs)
	if len(bs) == 0 {
		return nil
	}
	g := bs[0]
	return &breach{ID: g.ID, Title: breachTitle(g), Detail: cmp.Or(g.Detail, g.Title), More: len(bs) - 1}
}

// breachTitle dit le signal en une phrase, sans jargon : ce qui est arrivé, sur quoi, où.
func breachTitle(g store.IntrusionSignal) string {
	if strings.HasPrefix(g.Key, "illisible:") {
		return "Un fichier que le contrôle ne peut pas lire sur " + g.Node
	}
	return changeTitle(g)
}

// changeTitle : le titre d'un signal selon ce qui a changé.
func changeTitle(g store.IntrusionSignal) string {
	added := g.Change == "added"
	name := g.Key[strings.IndexByte(g.Key, ':')+1:]
	switch {
	case g.Check == "cles-ssh":
		user, _, _ := strings.Cut(name, ":")
		if added {
			return "Une clé SSH inconnue sur " + user + " " + deNode(g.Node)
		}
		return "Une clé SSH sur le compte de service " + user + " " + deNode(g.Node)
	case g.Check == checkAccounts && strings.HasPrefix(g.Key, "uid0:"):
		return "Un second compte root (" + name + ") sur " + g.Node
	case g.Check == checkAccounts && added && strings.HasPrefix(g.Key, "user:"):
		return "Un nouveau compte " + name + " sur " + g.Node
	case g.Check == "sudoers":
		return "Les droits root ont changé sur " + g.Node
	case g.Check == "cron" && added:
		return "Une nouvelle tâche planifiée sur " + g.Node
	case g.Check == "systemd" && added:
		return "Un nouveau service sur " + g.Node
	case g.Check == "ports" && added:
		return "Un nouveau port ouvert sur " + g.Node
	}
	return "Un signal d'intrusion " + g.Severity + " sur " + g.Node
}

// deNode : « de srv1 », mais « d'infra-1 » : l'élision devant une voyelle.
func deNode(name string) string {
	if r, _ := utf8.DecodeRuneInString(name); strings.ContainsRune("aeiouyàâäéèêëîïôöùûüAEIOUYÀÂÉÈÊÎÔÛ", r) {
		return "d'" + name
	}
	return "de " + name
}
