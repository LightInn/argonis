// Package intrusion cherche des signes d'une intrusion déjà en place (comptes ajoutés,
// clés SSH, tâches planifiées, ports, connexions) en lisant des fichiers connus d'une
// machine. Il ne dépend pas du store : le collecteur lui fournit un Reader.
//
// Contrainte de conception : ces contrôles ne doivent jamais gêner les applications.
// Tout passe par un Env qui borne les lectures (taille, débit) et un budget de temps.
package intrusion

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Severity est la gravité d'une observation.
type Severity string

// Gravités, de la plus haute à la plus basse.
const (
	SevCritical Severity = "critique"
	SevHigh     Severity = "haute"
	SevMedium   Severity = "moyenne"
	SevLow      Severity = "basse"
)

// Kind distingue une règle absolue (toujours anormale) d'un état à comparer à la référence.
type Kind string

// Une règle absolue, ou un état comparé à la référence.
const (
	KindRule  Kind = "rule"
	KindState Kind = "state"
)

// Observation est ce qu'un contrôle a vu. Elle ne contient jamais de secret : ni
// hachage de mot de passe, ni clé privée.
type Observation struct {
	Check       string
	Key         string
	Kind        Kind
	Severity    Severity
	Title       string
	Detail      string
	Fingerprint string // ce qui change quand l'élément change ; règle : si Detail ne le dit pas
	Path        string // fichier suivi (passage incrémental)
	Size        int64
	ModTime     time.Time
	// Expected : élément d'état démontrablement d'origine (fichier d'un paquet non modifié,
	// compte système sans shell ni mot de passe…). Reason dit pourquoi il est attendu, ou ce
	// qui mérite un regard. Ils aident à relire la référence ; ils ne changent rien aux signaux.
	Expected bool
	Reason   string
	Package  string // paquet qui livre ce fichier, quand il est connu
	// Program : pour un port, le programme qui l'écoute (processus, unité, paquet, conteneur
	// ou pod), lu à ce passage ; "" s'il ne se lit pas. Hors de l'empreinte (voir programs.go).
	Program string
	// Settles : la clé d'une règle de ce contrôle que cet état règle (« shell:postgres » pour un
	// compte de service que rien ne rend joignable). Un signal encore ouvert de cette règle se
	// clôt avec Reason pour raison, dans son historique.
	Settles string
	// Inert : l'élément ne donne par lui-même aucun accès (compte système sans shell ni mot de
	// passe, groupe sans droit d'administration, port de la boucle locale). Avec un paquet qui
	// livre le fichier tel quel, c'est la seule preuve qui rabaisse un ajout après validation :
	// une reconnaissance par le contenu (cloud-init, k3s…) se forge, elle ne sert qu'à replier
	// la référence initiale.
	Inert bool
	// Since : le périmètre du contrôle (Check.Scope) depuis lequel ce genre d'élément est suivi.
	// Une référence validée sur un périmètre plus ancien ne pouvait pas le contenir : il va
	// dans la liste à relire au lieu d'être un écart.
	Since int
}

// Check est un contrôle. Removal : la disparition d'une clé de la référence est un changement.
// Scope : son périmètre, augmenté chaque fois qu'il se met à suivre un nouveau genre d'élément
// (les observations de ce genre portent Since = Scope).
type Check struct {
	ID      string
	Removal bool
	Scope   int
	Run     func(ctx context.Context, e *Env) ([]Observation, error)
}

// Scopes : le périmètre de chaque contrôle, pour l'enregistrement d'un passage.
func Scopes(checks []Check) map[string]int {
	out := make(map[string]int, len(checks))
	for _, c := range checks {
		out[c.ID] = c.Scope
	}
	return out
}

// FileInfo décrit un fichier. Size < 0 : taille inconnue ; ModTime nul : date inconnue.
type FileInfo struct {
	Size    int64
	ModTime time.Time
	IsDir   bool
}

// Reader lit les fichiers d'une machine (locale ou instance Incus).
type Reader interface {
	Stat(ctx context.Context, path string) (FileInfo, error)
	// Read lit un fichier d'au plus limit octets, sinon ErrTooLarge.
	Read(ctx context.Context, path string, limit int64) ([]byte, error)
	// Tail lit la fin d'un fichier (au plus limit octets), ou ErrUnsupported.
	Tail(ctx context.Context, path string, limit int64) ([]byte, error)
	// List renvoie les noms d'un seul niveau, triés.
	List(ctx context.Context, dir string) ([]string, error)
}

// Erreurs de lecture communes à tous les Reader.
var (
	ErrNotExist    = errors.New("fichier absent")
	ErrTooLarge    = errors.New("fichier trop gros")
	ErrUnsupported = errors.New("opération non prise en charge")
	ErrIsDir       = errors.New("c'est un dossier")
	// ErrNotRegular : ni fichier ni dossier (FIFO, périphérique…) : on n'y touche pas, une
	// ouverture pourrait bloquer pour toujours.
	ErrNotRegular = errors.New("ce n'est pas un fichier normal")
	// ErrLinkLoop : un lien symbolique qui ne mène à aucun fichier (boucle, ou chaîne plus longue
	// que celle d'un système installé). La machine elle-même ne le lirait pas.
	ErrLinkLoop = errors.New("lien en boucle")
	// ErrUnreadable : un fichier requis manque ou est illisible. Le contrôle est « impossible »,
	// jamais « propre ».
	ErrUnreadable = errors.New("contrôle impossible")
	// ErrUnavailable : la machine n'offre pas ce que le contrôle lit (aucun journal
	// d'authentification lisible, par exemple). Le contrôle est « indisponible ici » : la
	// machine n'en est pas moins vérifiée par les autres contrôles.
	ErrUnavailable = errors.New("contrôle indisponible ici")
	// ErrSlow : une lecture arrêtée faute de temps ou par le système (machine chargée, mémoire
	// du service), pas parce qu'elle est impossible. Le contrôle est à refaire bientôt
	// (Result.Retry), sans attendre le lendemain. Le motif dit la cause ; ce texte s'en retire.
	ErrSlow = errors.New("à refaire")
)

// JournalReader est un Reader qui sait aussi lire le journal de systemd (journald) de la
// machine. Journal rend la sortie de « journalctl --output=json » pour ces unités (au plus
// limit octets, les entrées les plus récentes), ErrUnsupported si journald n'est pas lisible.
type JournalReader interface {
	Journal(ctx context.Context, q JournalQuery, limit int64) ([]byte, error)
}

// JournalQuery : ce qu'un contrôle lit du journal, les entrées les plus récentes d'abord.
type JournalQuery struct {
	Units   []string  // unités systemd (motifs acceptés : sshd@*.service)
	Entries int       // entrées rendues au plus
	Grep    string    // motif du message (PCRE, sensible à la casse), "" : tout
	Skip    []string  // avec Grep : messages écartés s'ils contiennent l'un de ces textes
	Since   time.Time // entrées plus anciennes ignorées, zéro : aucune borne
}

// Pattern : le motif PCRE que journalctl applique (Grep, sans les messages de Skip).
func (q JournalQuery) Pattern() string {
	if q.Grep == "" || len(q.Skip) == 0 {
		return q.Grep
	}
	skip := make([]string, len(q.Skip))
	for i, s := range q.Skip {
		skip[i] = regexp.QuoteMeta(s)
	}
	return "^(?!.*(?:" + strings.Join(skip, "|") + ")).*?(?:" + q.Grep + ")"
}

// Littéraux du paquet, nommés une fois.
const (
	checkAccounts  = "comptes"        // contrôle des comptes
	checkSSHLogins = "connexions-ssh" // contrôle des connexions SSH
	checkPreload   = "preload"        // contrôle de /etc/ld.so.preload
	checkSSHKeys   = "cles-ssh"       // contrôle des clés SSH autorisées
	checkPorts     = "ports"          // contrôle des ports en écoute
	checkSudoers   = "sudoers"        // contrôle des règles de sudo
	checkSystemd   = "systemd"        // contrôle des unités systemd
	rootUser       = "root"           // le compte root
	protoTCP       = "tcp"            // protocole des sockets écoutées
	protoUDP       = "udp"            // protocole des sockets écoutées
)
