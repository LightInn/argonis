package intrusion

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// decodeAddr lit une adresse de /proc/net/{tcp,udp}[6] : « HEXIP:HEXPORT », les mots de
// l'adresse étant écrits dans l'ordre des octets de la machine (petit-boutiste).
func decodeAddr(s string) (host string, port uint64, ok bool) {
	ipHex, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil || (len(ipHex) != 8 && len(ipHex) != 32) {
		return "", 0, false
	}
	raw := make([]byte, len(ipHex)/2)
	for i := range raw {
		v, err := strconv.ParseUint(ipHex[2*i:2*i+2], 16, 8)
		if err != nil {
			return "", 0, false
		}
		raw[i] = byte(v)
	}
	for w := 0; w+4 <= len(raw); w += 4 { // chaque mot de 32 bits est inversé
		raw[w], raw[w+1], raw[w+2], raw[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	return net.IP(raw).String(), port, true
}

func hostPort(host string, port uint64) string {
	if strings.Contains(host, ":") {
		return fmt.Sprintf("[%s]:%d", host, port)
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// CheckPorts suit les ports en écoute (TCP en état LISTEN, UDP en état « non connecté »).
// Un port qui se ferme n'est pas un changement : seul un nouveau port compte.
var CheckPorts = Check{ID: checkPorts, Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	var out []Observation
	seen := map[string]bool{}
	found := 0
	for _, f := range []struct{ file, proto, state string }{
		{protoTCP, protoTCP, "0A"}, {"tcp6", protoTCP, "0A"}, {protoUDP, protoUDP, "07"}, {"udp6", protoUDP, "07"},
	} {
		b, err := e.Read(ctx, "/proc/net/"+f.file)
		if skippable(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("/proc/net/%s : %w", f.file, err)
		}
		lines := strings.Split(string(b), "\n")
		if !strings.Contains(lines[0], "local_address") { // un fichier vide n'est pas « aucun port »
			return nil, fmt.Errorf("/proc/net/%s vide ou illisible : %w", f.file, ErrUnreadable)
		}
		found++
		for i, l := range lines {
			fl := strings.Fields(l)
			if i == 0 || len(fl) < 4 || fl[3] != f.state {
				continue
			}
			host, port, ok := decodeAddr(fl[1])
			if !ok {
				continue
			}
			// Bruit : les ports éphémères de la boucle locale (CRI de containerd…) et l'UDP éphémère
			// changent chaque jour. Un port TCP ouvert à tout le réseau reste toujours suivi.
			if port >= 32768 && (f.proto == protoUDP || host == "127.0.0.1" || host == "::1") {
				continue
			}
			addr := hostPort(host, port)
			key := f.proto + ":" + addr
			if seen[key] {
				continue
			}
			seen[key] = true
			local := isLoopback(host)
			sev := SevHigh // joignable depuis le réseau
			if local {
				sev = SevMedium
			}
			out = append(out, Observation{
				Check: checkPorts, Key: key, Kind: KindState, Severity: sev,
				Title: "Port " + f.proto + " en écoute : " + addr, Detail: "en écoute sur " + addr, Fingerprint: key,
				Reason: portReason(f.proto, host, port), Expected: local, Inert: local,
			})
		}
	}
	if found == 0 {
		return nil, fmt.Errorf("/proc/net illisible : %w", ErrUnreadable)
	}
	publishedBy(ctx, e, out)
	namePrograms(ctx, e, out)
	return out, nil
}}

func isLoopback(host string) bool { return strings.HasPrefix(host, "127.") || host == "::1" }

// Ports publiés par Docker : le moteur garde, pour chaque conteneur, son nom, son image et ses
// ports publiés (/var/lib/docker/containers/<id>/config.v2.json et hostconfig.json). Un port
// ouvert à tout le réseau qu'un conteneur en marche publie y est rattaché ; ceux de Coolify
// lui-même sont attendus, les autres restent à regarder, avec le conteneur qui les ouvre.
const (
	dockerContainers = "/var/lib/docker/containers"
	maxContainers    = 200
)

type container struct{ name, image string }

// coolifyContainers : conteneurs de Coolify, avec le début de leur image et leur rôle.
var coolifyContainers = map[string][2]string{
	"coolify":          {"ghcr.io/coollabsio/coolify:", "le tableau de bord de Coolify"},
	"coolify-realtime": {"ghcr.io/coollabsio/coolify-realtime:", "le temps réel de Coolify"},
	"coolify-proxy":    {"traefik:", "le proxy de Coolify (Traefik)"},
	"coolify-sentinel": {"ghcr.io/coollabsio/sentinel:", "la surveillance de Coolify"},
}

// publishedBy rattache aux conteneurs les ports ouverts à tout le réseau (sauf SSH et DHCP).
func publishedBy(ctx context.Context, e *Env, obs []Observation) {
	need := false
	for _, o := range obs {
		need = need || (!o.Expected && !strings.HasSuffix(o.Key, ":22") && !strings.HasSuffix(o.Key, ":68"))
	}
	if !need {
		return
	}
	pub := dockerPublished(ctx, e)
	for i, o := range obs {
		proto, addr, _ := strings.Cut(o.Key, ":")
		port := addr[strings.LastIndex(addr, ":")+1:]
		c, ok := pub[proto+":"+port]
		if !ok || o.Expected {
			continue
		}
		by := reasonDocker + c.name + " (" + c.image + ")"
		if k, ok := coolifyContainers[c.name]; ok && strings.HasPrefix(c.image, k[0]) {
			obs[i].Expected, obs[i].Reason = true, by+", "+k[1]
			continue
		}
		obs[i].Reason = strings.Replace(o.Reason, " : vérifiez", ", "+by+" : vérifiez", 1)
	}
}

// dockerPublished : « tcp:443 » → le conteneur en marche qui publie ce port. Une lecture
// impossible n'empêche rien : le port reste simplement à regarder sans conteneur.
func dockerPublished(ctx context.Context, e *Env) map[string]container {
	out := map[string]container{}
	ids, err := e.List(ctx, dockerContainers)
	if err != nil || len(ids) > maxContainers {
		return out
	}
	for _, id := range ids {
		c, ports := readContainer(ctx, e, dockerContainers+"/"+id+"/")
		for _, p := range ports {
			out[p] = c
		}
	}
	return out
}

// readContainer : le conteneur en marche du dossier dir et les ports qu'il publie (« tcp:443 »).
// Seuls son nom, son image et ses ports sont lus : son environnement (des secrets) est ignoré.
func readContainer(ctx context.Context, e *Env, dir string) (container, []string) {
	var cfg struct {
		Name   string `json:"Name"`
		Config struct {
			Image string `json:"Image"`
		} `json:"Config"`
		State struct {
			Running bool `json:"Running"`
		} `json:"State"`
	}
	var host struct {
		PortBindings map[string][]struct {
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
	}
	b, err := e.Read(ctx, dir+"config.v2.json")
	if err != nil || json.Unmarshal(b, &cfg) != nil || !cfg.State.Running {
		return container{}, nil
	}
	if b, err = e.Read(ctx, dir+"hostconfig.json"); err != nil || json.Unmarshal(b, &host) != nil {
		return container{}, nil
	}
	var ports []string
	for spec, binds := range host.PortBindings {
		_, proto, _ := strings.Cut(spec, "/")
		for _, bd := range binds {
			if bd.HostPort != "" {
				ports = append(ports, cmp.Or(proto, protoTCP)+":"+bd.HostPort)
			}
		}
	}
	return container{strings.TrimPrefix(cfg.Name, "/"), cfg.Config.Image}, ports
}

// usualPorts : services qu'un port désigne d'ordinaire. Ce n'est qu'un indice pour relire :
// rattacher un port au programme qui l'ouvre demanderait de parcourir /proc.
var usualPorts = map[string]string{
	"tcp:22": "SSH", "tcp:25": "courrier (SMTP)", "tcp:53": "DNS", "udp:53": "DNS", "udp:67": "serveur DHCP",
	"udp:68": "client DHCP", "tcp:80": "web (HTTP)", "tcp:443": "web (HTTPS)", "udp:443": "web (HTTP/3)",
	"udp:123": "heure (NTP)", "udp:323": "heure (chrony)", "udp:546": "client DHCPv6", "tcp:5355": "noms locaux (LLMNR)",
	"udp:5355": "noms locaux (LLMNR)", "udp:5353": "noms locaux (mDNS)", "tcp:6443": "API Kubernetes", "tcp:10250": "kubelet",
	"tcp:8443": "API Incus", "tcp:2375": "API Docker sans chiffrement", "tcp:2376": "API Docker",
	"tcp:6444": "API interne de k3s", "tcp:10248": "kubelet (santé)", "tcp:10249": "kube-proxy (mesures)", "tcp:10256": "kube-proxy (santé)",
	"tcp:10257": "kube-controller-manager", "tcp:10258": "cloud-controller-manager", "tcp:10259": "kube-scheduler",
	"udp:8472": "réseau des pods de k3s (flannel)", "tcp:5432": "PostgreSQL", "tcp:3306": "MySQL ou MariaDB", "tcp:6379": "Redis",
	"tcp:27017": "MongoDB",
}

// portReason dit qui peut joindre le port et, s'il est courant, ce qu'il sert d'ordinaire.
func portReason(proto, host string, port uint64) string {
	r := "ouvert à tout le réseau"
	switch {
	case isLoopback(host):
		if host == "127.0.0.53" || host == "127.0.0.54" {
			return "local seulement (boucle locale), le résolveur DNS de systemd-resolved : injoignable depuis le réseau"
		}
		r = "local seulement (boucle locale)"
	case host != "0.0.0.0" && host != "::":
		r = "ouvert sur l'adresse " + host
	}
	if s, ok := usualPorts[fmt.Sprintf("%s:%d", proto, port)]; ok {
		r += ", d'ordinaire " + s
	}
	if isLoopback(host) {
		return r + " : injoignable depuis le réseau"
	}
	return r + " : vérifiez que vous l'attendez"
}

// sshAccepted : une connexion réussie, au début du message de sshd, jamais au milieu. sshd
// recopie tel quel, espaces compris, le nom d'utilisateur que propose un client qui n'est pas
// connecté (« Invalid user … from … ») : lu n'importe où dans le message, ce nom ferait écrire à
// n'importe qui une « connexion de root par mot de passe » depuis l'adresse de son choix.
var sshAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+(?: |$)`)

// sshEntry : un message du serveur SSH et son heure (zéro : inconnue).
type sshEntry struct {
	msg string
	at  time.Time
}

// authLogEntries garde les messages de sshd d'un journal de syslog, avec leur heure. Une ligne
// d'un autre programme (sudo, su, ou « logger » lancé par un compte) n'est jamais lue comme une
// connexion. syslog ne sait pas qui écrit : un compte local peut encore se dire sshd ; seul
// journald le sait (l'unité d'une entrée n'est pas déclarée par le programme).
func authLogEntries(lines []string, now time.Time) []sshEntry {
	out := make([]sshEntry, 0, len(lines))
	for _, l := range lines {
		head, msg, ok := strings.Cut(l, ": ")
		f := strings.Fields(head)
		if !ok || len(f) < 2 {
			continue
		}
		prog, _, _ := strings.Cut(f[len(f)-1], "[")
		if prog != "sshd" && prog != "sshd-session" {
			continue
		}
		out = append(out, sshEntry{msg: msg, at: syslogTime(f, now)})
	}
	return out
}

// syslogTime lit l'heure d'une ligne de syslog : RFC 3339 (rsyslog de Debian 12 et suivantes),
// ou « Dec 20 14:02:11 » sans année ni fuseau (l'heure locale, l'année qui ne la met pas dans
// le futur). Zéro si elle est illisible.
func syslogTime(f []string, now time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, f[0]); err == nil {
		return t
	}
	if len(f) < 4 {
		return time.Time{}
	}
	t, err := time.ParseInLocation("Jan 2 15:04:05", f[0]+" "+f[1]+" "+f[2], time.Local)
	if err != nil {
		return time.Time{}
	}
	t = t.AddDate(now.Year(), 0, 0)
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}

// authLogs : journaux d'authentification de syslog (Debian et Ubuntu, puis Fedora et RHEL).
var authLogs = []string{"/var/log/auth.log", "/var/log/secure"}

// sshUnits : unités du serveur SSH (Debian et Ubuntu, puis les autres), et leurs instances
// par connexion quand le serveur est lancé par son socket (ssh.socket de Debian 13 : une
// connexion, une unité sshd@<n>-<adresses>.service).
var sshUnits = []string{"ssh.service", "sshd.service", "sshd@*.service", "ssh@*.service"}

// journalEntries : entrées du journal de systemd lues au plus, les plus récentes.
const journalEntries = 2000

// Seules les connexions réussies sont lues dans le journal, sur une semaine : les refus
// (des dizaines de milliers par semaine sur un serveur exposé) et les messages de session ne
// prennent pas la place des connexions dans les entrées lues. Le contrôle passe chaque jour,
// et un outil de déploiement qui se connecte en boucle (Coolify : des centaines par jour)
// tient dans la limite ; ses connexions ne font qu'une ligne, par compte et par adresse.
const (
	sshAcceptedGrep = "^Accepted "
	sshWindow       = 7 * 24 * time.Hour
)

// CheckSSHLogins suit qui se connecte en SSH et d'où, et signale un accès root par mot de
// passe. Il lit la fin du journal d'authentification de syslog ; à défaut (Debian 12 et
// suivantes n'en ont plus : journald seul), le journal de systemd. Un journal trop gros rend le
// contrôle impossible : il n'est jamais lu en entier. Une machine qui n'offre aucun des deux
// rend le contrôle « indisponible ici », sans la déclarer pour autant non vérifiée.
var CheckSSHLogins = Check{ID: checkSSHLogins, Removal: false, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	t := newSSHTally()
	if err := sshRead(ctx, e, t); err != nil {
		return nil, err
	}
	obs := t.observations()
	t.explainRootPassword(ctx, e, obs)
	return obs, nil
}}

// sshPasses : lectures du journal au plus par passage. Quand les connexions d'une même
// adresse et d'un même compte remplissent une lecture (un outil de déploiement qui se connecte
// en boucle), elles sont comptées puis écartées de la suivante, qui remonte plus loin.
const sshPasses = 4

func sshRead(ctx context.Context, e *Env, t *sshTally) error {
	var tooBig error
	for _, p := range authLogs {
		b, err := e.Tail(ctx, p)
		switch {
		case err == nil:
			t.add(authLogEntries(strings.Split(string(b), "\n"), time.Now()))
			return nil
		case errors.Is(err, ErrTooLarge):
			tooBig = fmt.Errorf("%s trop gros pour être lu sans coût : %w", p, ErrUnreadable)
		case !skippable(err):
			return fmt.Errorf("%s : %w", p, err)
		}
	}
	q := JournalQuery{Units: sshUnits, Entries: journalEntries, Grep: sshAcceptedGrep, Since: time.Now().Add(-sshWindow)}
	for pass := range sshPasses {
		b, err := e.Journal(ctx, q)
		switch {
		case err != nil && pass > 0:
			return nil // ce qui a été lu reste vrai ; la passe suivante remontera de nouveau
		case err != nil:
			return sshJournalError(ctx, e, err, tooBig)
		}
		ents := journalRecords(b)
		if slices.ContainsFunc(ents, func(e sshEntry) bool {
			return slices.ContainsFunc(q.Skip, func(s string) bool { return strings.Contains(e.msg, s) })
		}) {
			return nil // le journalctl n'applique pas le motif : relire rendrait la même chose
		}
		top, method, filtered := t.add(ents)
		full := len(ents) >= q.Entries || int64(len(b)) >= MaxJournal-MaxJournal/8
		if !full || !filtered || top == nil {
			return nil // toute la semaine est lue, ou le journalctl ne filtre pas (une lecture)
		}
		top.partial = true
		q.Skip = append(q.Skip, "Accepted "+method+" for "+top.acct+" from "+top.ip+" port ")
	}
	return nil
}

// sshJournalError : le journal de systemd n'a pas été lu. Lu trop lentement, le contrôle est à
// refaire (ErrSlow). S'il n'est pas lisible d'ici alors qu'il existe sur la machine,
// le contrôle est impossible (machine non vérifiée) : on ne perd pas le suivi des connexions
// sans le dire. Seule une machine sans aucun journal rend le contrôle indisponible.
func sshJournalError(ctx context.Context, e *Env, err, tooBig error) error {
	dir, serr := journalDir(ctx, e)
	switch {
	case errors.Is(err, ErrSlow):
		// Lisible, mais pas lu à temps (machine chargée) : le dire tel quel, sans le déclarer
		// illisible ; le passage est refait bientôt (Result.Retry).
		return fmt.Errorf("la lecture du journal de systemd (%s) n'a pas abouti : %w : %w", cmp.Or(dir, "journald"), err, ErrUnreadable)
	case tooBig != nil:
		return tooBig
	case serr != nil:
		return fmt.Errorf("journal de systemd : %w ; %w", serr, ErrUnreadable)
	case dir != "":
		return fmt.Errorf("pas de journal d'authentification, et le journal de systemd (%s) n'est pas lisible d'ici : %w : %w", dir, err, ErrUnreadable)
	}
	return fmt.Errorf("aucun journal sur cette machine (ni %s, ni journal de systemd) : %w", strings.Join(authLogs, ", "), ErrUnavailable)
}

// journalDirs : où journald écrit, de façon persistante ou non.
var journalDirs = []string{"/var/log/journal", "/run/log/journal"}

// journalDir rend le premier dossier de journald présent, ou "" s'il n'y en a aucun.
func journalDir(ctx context.Context, e *Env) (string, error) {
	for _, d := range journalDirs {
		_, err := e.Stat(ctx, d)
		switch {
		case err == nil:
			return d, nil
		case !errors.Is(err, ErrNotExist):
			return "", fmt.Errorf("%s : %w", d, err)
		}
	}
	return "", nil
}

// journalRecords extrait le champ MESSAGE de chaque ligne de « journalctl --output=json », et
// son heure (__REALTIME_TIMESTAMP, en microsecondes, que journalctl donne toujours). Un message
// qui n'est pas de l'UTF-8 y est un tableau d'octets. Une ligne illisible (la dernière, coupée
// par la limite de lecture) est ignorée.
func journalRecords(b []byte) []sshEntry {
	var out []sshEntry
	for _, l := range strings.Split(string(b), "\n") {
		var ent struct {
			Message json.RawMessage `json:"MESSAGE"`
			At      string          `json:"__REALTIME_TIMESTAMP"`
		}
		if l == "" || json.Unmarshal([]byte(l), &ent) != nil || len(ent.Message) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(ent.Message, &s) != nil {
			var raw []byte // un tableau JSON de nombres de 0 à 255
			if json.Unmarshal(ent.Message, &raw) != nil {
				continue
			}
			s = string(raw)
		}
		e := sshEntry{msg: s}
		if us, err := strconv.ParseInt(ent.At, 10, 64); err == nil && us > 0 {
			e.at = time.UnixMicro(us).UTC()
		}
		out = append(out, e)
	}
	return out
}

// sshLogin : les connexions réussies d'un compte depuis une adresse.
type sshLogin struct {
	acct, ip   string
	n          int // le plus grand nombre vu dans une lecture (chacune contient les précédentes)
	methods    []string
	partial    bool // ses connexions remplissaient une lecture : il y en a au moins n
	rootPw     string
	rootPwN    int       // connexions de root par mot de passe, comptées comme n
	rootPwLast time.Time // la plus récente (zéro : heure inconnue)
}

// rootPassword : une méthode par mot de passe, celle que la règle signale pour root.
func rootPassword(method string) bool {
	return method == "password" || strings.HasPrefix(method, "keyboard-interactive")
}

// seen compte une connexion de plus dans la lecture en cours (n : son rang dans cette lecture ;
// pw : son rang parmi celles de root par mot de passe).
func (g *sshLogin) seen(n, pw int, method string, at time.Time) {
	g.n = max(g.n, n)
	if !slices.Contains(g.methods, method) {
		g.methods = append(g.methods, method)
	}
	if pw > 0 {
		g.rootPw = cmp.Or(g.rootPw, method)
		g.rootPwN = max(g.rootPwN, pw)
		if at.After(g.rootPwLast) {
			g.rootPwLast = at
		}
	}
}

// sshTally agrège les connexions par compte et par adresse, les plus récentes d'abord.
type sshTally struct {
	order []string
	by    map[string]*sshLogin
	keys  map[string][]keyLogin // adresse : connexions par clé (une lecture peut en redonner)
}

// keyLogin : une connexion par clé, son compte, son heure et l'empreinte que sshd en donne.
type keyLogin struct {
	acct, fp string
	at       time.Time
}

func newSSHTally() *sshTally {
	return &sshTally{by: map[string]*sshLogin{}, keys: map[string][]keyLogin{}}
}

// installWindow : une connexion par clé qui suit d'aussi près une connexion de root par mot
// de passe depuis la même adresse ressemble à la mise en service de la machine (le mot de
// passe initial de l'hébergeur, puis le dépôt d'une clé).
const installWindow = 15 * time.Minute

// installKey : la première connexion par clé depuis l'adresse de g qui suit, dans
// installWindow, la dernière connexion de root par mot de passe.
func (t *sshTally) installKey(g *sshLogin) (keyLogin, bool) {
	var best keyLogin
	for _, k := range t.keys[g.ip] {
		if k.fp == "" || !k.at.After(g.rootPwLast) || k.at.Sub(g.rootPwLast) > installWindow {
			continue
		}
		if best.at.IsZero() || k.at.Before(best.at) {
			best = k
		}
	}
	return best, !best.at.IsZero()
}

// explainRootPassword complète la règle de root par mot de passe quand une connexion par clé
// la suit de près depuis la même adresse : l'heure, l'empreinte, et si la clé est autorisée
// pour ce compte (son fichier devient celui du signal : le remède dit alors de fermer le mot
// de passe, plutôt que de bloquer l'adresse). Les fichiers ne sont lus que dans ce cas.
func (t *sshTally) explainRootPassword(ctx context.Context, e *Env, obs []Observation) {
	var accs []account
	for i := range obs {
		o := &obs[i]
		if !strings.HasPrefix(o.Key, "sshroot:") {
			continue
		}
		g := t.by[rootUser+"@"+strings.TrimPrefix(o.Key, "sshroot:")]
		if g == nil || g.rootPwLast.IsZero() {
			continue
		}
		k, ok := t.installKey(g)
		if !ok {
			continue
		}
		short := k.fp
		if len(short) > len("SHA256:")+12 {
			short = short[:len("SHA256:")+12] + "…"
		}
		o.Detail += ", suivie à " + k.at.UTC().Format("15:04:05") + " d'une connexion par clé " + short + " de " + k.acct + " depuis la même adresse"
		if accs == nil {
			accs, _ = readAccounts(ctx, e)
		}
		path, comment := authorizedKeyFile(ctx, e, accs, k.acct, k.fp)
		o.Detail += keyNote(k.acct, path, comment)
		o.Path = path
	}
}

// keyNote : ce qu'on sait de la clé qui a suivi le mot de passe, sans conclure. Autorisée, c'est
// le geste de la mise en service comme celui de qui a eu le mot de passe et posé sa clé : rien ici
// ne les distingue, le remède donne les deux voies. Le commentaire aide à reconnaître la clé, mais
// se choisit ; l'empreinte, non.
func keyNote(acct, path, comment string) string {
	if path == "" {
		return " ; cette clé n'est dans aucun fichier authorized_keys de " + acct
	}
	c := "sans commentaire"
	if comment != "" {
		c = "commentaire « " + cleanName(comment) + " »"
	}
	return " ; cette clé est autorisée pour " + acct + " (" + c + ")"
}

// authorizedKeyFile : le fichier authorized_keys du compte qui autorise la clé d'empreinte
// fp et le commentaire de sa ligne, ou "" (compte inconnu, fichier illisible, clé absente).
func authorizedKeyFile(ctx context.Context, e *Env, accs []account, acct, fp string) (path, comment string) {
	i := slices.IndexFunc(accs, func(a account) bool { return a.name == acct && a.home != "" })
	if i < 0 {
		return "", ""
	}
	for _, name := range []string{"authorized_keys", "authorized_keys2"} {
		path := strings.TrimRight(accs[i].home, "/") + "/.ssh/" + name
		if b, err := e.Read(ctx, path); err == nil {
			if c, ok := keyFingerprints(b)[fp]; ok {
				return path, c
			}
		}
	}
	return "", ""
}

// keyFingerprints : les clés d'un fichier authorized_keys, empreinte SHA256 → commentaire.
func keyFingerprints(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		tok := splitFields(strings.TrimSpace(l))
		i := slices.IndexFunc(tok, isKeyType)
		if i < 0 || i+1 >= len(tok) {
			continue
		}
		if blob, err := base64.StdEncoding.DecodeString(tok[i+1]); err == nil {
			sum := sha256.Sum256(blob)
			out["SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:])] = trunc(strings.Join(tok[i+2:], " "), 60)
		}
	}
	return out
}

// add compte les connexions d'une lecture. Elle rend le compte et l'adresse les plus
// fréquents de cette lecture avec leur méthode (ce que la lecture suivante écarte : une
// connexion de root par mot de passe depuis l'adresse d'un outil qui se connecte par clé reste
// lue), et si tous les messages étaient des connexions (le journalctl a appliqué le motif).
func (t *sshTally) add(entries []sshEntry) (top *sshLogin, topMethod string, filtered bool) {
	count := map[string]int{}    // compte@adresse
	byMethod := map[string]int{} // méthode compte@adresse
	rootPw := map[string]int{}   // compte@adresse, connexions de root par mot de passe
	filtered = true
	best := 0
	for _, e := range entries {
		m := sshAccepted.FindStringSubmatch(e.msg)
		if m == nil {
			filtered = filtered && (e.msg == "" || strings.HasPrefix(e.msg, "Accepted "))
			continue
		}
		method, acct, ip := m[1], m[2], m[3]
		key := acct + "@" + ip
		g := t.by[key]
		if g == nil {
			g = &sshLogin{acct: acct, ip: ip}
			t.by[key] = g
			t.order = append(t.order, key)
		}
		count[key]++
		if acct == rootUser && rootPassword(method) {
			rootPw[key]++
		}
		g.seen(count[key], rootPw[key], method, e.at)
		if method == "publickey" && !e.at.IsZero() {
			t.keys[ip] = append(t.keys[ip], keyLogin{acct: acct, fp: sshKeyFingerprint(e.msg), at: e.at})
		}
		mk := method + " " + key
		byMethod[mk]++
		if byMethod[mk] > best {
			best, top, topMethod = byMethod[mk], g, method
		}
	}
	return top, topMethod, filtered
}

// sshKeyFingerprint : l'empreinte que sshd donne à la fin d'une connexion par clé
// (« … ssh2: ED25519 SHA256:… »), ou "".
func sshKeyFingerprint(msg string) string {
	f := strings.Fields(msg)
	if len(f) > 0 && strings.HasPrefix(f[len(f)-1], "SHA256:") {
		return f[len(f)-1]
	}
	return ""
}

// rootDetail : de quoi reconnaître les connexions de root par mot de passe d'une adresse :
// leur nombre et l'heure de la dernière (UTC), dans le journal lu.
func (g *sshLogin) rootDetail() string {
	n := strconv.Itoa(g.rootPwN)
	if g.partial {
		n = "au moins " + n
	}
	word := " connexion"
	if g.rootPwN > 1 {
		word += "s"
	}
	d := "méthode " + g.rootPw + " ; " + n + word + " de root par mot de passe depuis " + g.ip +
		" dans le journal lu (une semaine au plus)"
	if !g.rootPwLast.IsZero() {
		d += ", la dernière le " + g.rootPwLast.UTC().Format("2006-01-02 à 15:04") + " UTC"
	}
	return d
}

// observations : une par compte et par adresse, avec le nombre de connexions, et l'accès de
// root par mot de passe relevé à part.
func (t *sshTally) observations() []Observation {
	var out []Observation
	for _, key := range t.order {
		g := t.by[key]
		n := strconv.Itoa(g.n)
		if g.partial {
			n = "au moins " + n + " (connexions répétées : seules les plus récentes sont comptées)"
		}
		out = append(out, Observation{
			Check: checkSSHLogins, Key: "ssh:" + key, Kind: KindState, Severity: SevMedium,
			Title: "Connexion SSH de " + g.acct + " depuis " + g.ip, Fingerprint: "ssh:" + key,
			Detail: "connexions réussies dans le journal lu (une semaine au plus) : " + n + ", méthode " + strings.Join(g.methods, ", "),
			Reason: "connexion réussie vue dans le journal : vérifiez que c'était vous",
		})
		if g.rootPw != "" {
			out = append(out, Observation{
				Check: checkSSHLogins, Key: "sshroot:" + g.ip, Kind: KindRule, Severity: SevHigh,
				Title: "Connexion de root par mot de passe depuis " + g.ip, Detail: g.rootDetail(),
				Fingerprint: "sshroot:" + g.ip, // le détail compte les connexions : il bouge seul
			})
		}
	}
	return out
}
