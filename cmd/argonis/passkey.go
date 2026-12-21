package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/where"
)

const schemeHTTPS = "https"

// runPasskey gère les passkeys du dashboard : un code à usage unique pour en enregistrer une
// (la première ne peut pas l'être autrement), leur liste et leur révocation.
func runPasskey(ctx context.Context, args []string) (err error) {
	usage := errors.New("usage : argonis passkey add [--lecture [--dossier nom]] | list | revoke <id> | sessions [--close <id> | --close-all]")
	if len(args) == 0 {
		return usage
	}
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	switch args[0] {
	case "add":
		role, folder, ok := passkeyAddArgs(args[1:])
		if !ok {
			return usage
		}
		return passkeyAdd(ctx, cfg, st, role, folder)
	case actionList:
		return passkeyList(ctx, st)
	case "sessions":
		return passkeySessions(ctx, st, args[1:], usage)
	case actionRevoke:
		if len(args) != 2 {
			return usage
		}
		if err := st.DeletePasskey(ctx, args[1]); err != nil {
			return fmt.Errorf("révocation de la passkey %s: %w", args[1], err)
		}
		if err := st.LogAccess(ctx, store.AccessEvent{Kind: store.AccessPasskeyRevoke, Method: "commande", Who: args[1], Addr: "serveur"}, ""); err != nil {
			fmt.Fprintln(os.Stderr, "journal des accès non écrit :", err)
		}
		fmt.Printf("Passkey %s révoquée : ses sessions sont fermées.\n", args[1])
		return nil
	}
	return usage
}

// passkeyAddArgs lit les options de passkey add : rien (administration), --lecture, ou
// --lecture --dossier nom.
func passkeyAddArgs(args []string) (role, folder string, ok bool) {
	switch {
	case len(args) == 0:
		return store.RoleAdmin, "", true
	case len(args) == 1 && args[0] == "--lecture":
		return store.RoleReader, "", true
	case len(args) == 3 && args[0] == "--lecture" && args[1] == "--dossier" && args[2] != "":
		return store.RoleReader, args[2], true
	}
	return "", "", false
}

// passkeyAdd émet le code et dit où le saisir. Avec role RoleReader, la passkey enregistrée ne
// donnera qu'un accès en lecture (un collègue) ; avec un dossier, limité à ses cibles (un
// client, une équipe).
func passkeyAdd(ctx context.Context, cfg config.Config, st *store.Store, role, folder string) error {
	if os.Geteuid() != 0 && cfg.Place.OnHost() { // dans un pod, c'est l'accès au cluster qui protège
		fmt.Fprintln(os.Stderr, "Conseil : lancez cette commande en root (sudo) ; seul l'administrateur du serveur doit pouvoir émettre ces codes.")
	}
	if err := checkFolderExists(ctx, st, folder); err != nil {
		return err
	}
	code, exp, err := st.CreatePasskeyCodeScoped(ctx, store.PasskeyCodeTTL, role, folder)
	if err != nil {
		return err
	}
	what := "d'une passkey"
	switch {
	case folder != "":
		what = "d'une passkey en lecture seule limitée au dossier « " + folder + " » (ses cibles seulement, aucune modification)"
	case role == store.RoleReader:
		what = "d'une passkey en lecture seule (sans réglages ni suivi, aucune modification)"
	}
	fmt.Printf("    Code d'enregistrement %s, à usage unique, valable jusqu'à %s :\n\n      %s\n\n", what, exp.Local().Format("15:04"), code)
	if cfg.Place.InPod() {
		fmt.Print(podLoginHelp(dashboardBase(ctx, cfg, st), cfg.Place, listenPort(webListen(ctx, cfg, st))))
		return nil
	}
	fmt.Print(loginHelp(dashboardBase(ctx, cfg, st), webListen(ctx, cfg, st)))
	return nil
}

// podLoginHelp : où ouvrir la page de connexion quand Argonis tourne dans un pod. Une passkey
// demande HTTPS avec un nom (l'Ingress du chart) ou localhost (kubectl port-forward) : ni
// tunnel SSH ni serveur où se connecter.
func podLoginHelp(base string, place where.Place, port string) string {
	forward := "    Depuis un poste qui a accès au cluster :\n\n      " + place.Kubectl("port-forward svc/"+place.Release+" "+port) +
		"\n\n    puis ouvrez la page de connexion, " + pasteCode + " :\n\n      http://localhost:" + port + "/connexion\n"
	if u, err := url.Parse(base); err == nil && u.Scheme == schemeHTTPS && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
		return "    Ouvrez la page de connexion du dashboard, " + pasteCode + " :\n\n      " + strings.TrimRight(base, "/") + "/connexion\n"
	}
	return forward + "\n    Avec un Ingress en HTTPS (valeurs du chart ingress.enabled, ingress.host et ingress.tls) et le réglage « Adresse du dashboard », le port-forward devient inutile.\n"
}

// listenPort : le port d'une adresse d'écoute, 8484 s'il ne se lit pas.
func listenPort(listen string) string {
	if _, port, err := net.SplitHostPort(listen); err == nil && port != "" && port != "0" {
		return port
	}
	return "8484"
}

// checkFolderExists refuse un dossier que ne désigne aucune règle : une faute de frappe
// donnerait un accès qui ne montre rien. store.NoFolder (les cibles sans dossier) est permis.
func checkFolderExists(ctx context.Context, st *store.Store, folder string) error {
	if folder == "" || folder == store.NoFolder {
		return nil
	}
	fs, err := st.Folders(ctx, store.WholeFleet)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(fs))
	for _, f := range fs {
		if f.Name == folder {
			return nil
		}
		names = append(names, f.Name)
	}
	if len(names) == 0 {
		return fmt.Errorf("dossier %q inconnu : aucune règle de dossier n'est réglée (Réglages › Flotte)", folder)
	}
	return fmt.Errorf("dossier %q inconnu ; dossiers actuels : %s", folder, strings.Join(names, ", "))
}

// webListen : l'adresse où le dashboard en marche écoute, publiée à son démarrage, sinon celle
// de la configuration de cette commande. Lancée sans l'environnement du service (web.env), la
// commande proposerait sinon un tunnel vers le port par défaut, pas vers le vrai. L'adresse
// publiée vient d'argonis-web, exposé et sans privilèges, et finit dans une commande que
// l'administrateur colle dans son shell : seule une adresse d'écoute ordinaire est reprise.
func webListen(ctx context.Context, cfg config.Config, st *store.Store) string {
	if v, err := st.Meta(ctx, store.MetaWebListen); err == nil && plainListen(v) {
		return v
	}
	return cfg.Listen
}

// plainListen : une adresse d'écoute hôte:port sans rien qu'un shell interprète. L'hôte est
// vide, une adresse IP littérale ou un nom fait de lettres, chiffres, points et tirets ; le
// port, un nombre de 1 à 65535.
func plainListen(v string) bool {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return false
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return false
	}
	return host == "" || net.ParseIP(host) != nil || plainHost(host)
}

// plainHost : un nom fait de lettres, chiffres, points et tirets, sans tiret en tête.
func plainHost(host string) bool {
	if strings.HasPrefix(host, "-") {
		return false
	}
	return !strings.ContainsFunc(host, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '.' && r != '-'
	})
}

// dashboardBase : l'adresse du dashboard telle qu'elle est réglée, celle de la base (réglage
// alerts.dashboard_url) d'abord, sinon ARGONIS_DASHBOARD_URL. Vide : rien n'est réglé.
func dashboardBase(ctx context.Context, cfg config.Config, st *store.Store) string {
	if cur, _, err := settings.Snapshot(ctx, st, cfg); err == nil {
		for _, c := range cur {
			if c.Key == "alerts.dashboard_url" && c.Value != "" {
				return c.Value
			}
		}
	}
	return cfg.DashboardURL
}

// loginHelp dit où ouvrir la page de connexion pour enregistrer une passkey, d'après l'adresse
// réglée du dashboard (base, vide si aucune) et celle où il écoute (listen). Une passkey ne
// s'enregistre que sur HTTPS avec un nom de domaine, ou sur localhost : une autre adresse est
// montrée telle quelle, puis le tunnel SSH qui mène à localhost.
func loginHelp(base, listen string) string {
	target, port := tunnelTarget(listen)
	tunnel := func(local string) string {
		return "ssh -L " + local + ":" + target + ":" + port + " serveur"
	}
	viaTunnel := "    Depuis votre poste, ouvrez un tunnel SSH :\n\n      " + tunnel(port) +
		"\n\n    puis ouvrez la page de connexion, " + pasteCode + " :\n\n      http://localhost:" + port + "/connexion\n" +
		"\n    Avec un nom de domaine en HTTPS (réglage « adresse du dashboard »), le tunnel devient inutile.\n"
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != schemeHTTPS) {
		return listenHelp(listen, port) + viaTunnel
	}
	login := strings.TrimRight(base, "/") + "/connexion"
	host := u.Hostname()
	switch {
	case host == hostLocal:
		return "    Ouvrez la page de connexion du dashboard, " + pasteCode + " :\n\n      " + login +
			"\n\n    Depuis un autre poste, ouvrez d'abord un tunnel SSH : " + tunnel(cmp.Or(u.Port(), port)) + "\n"
	case u.Scheme == schemeHTTPS && net.ParseIP(host) == nil:
		return "    Ouvrez la page de connexion du dashboard, " + pasteCode + " :\n\n      " + login + "\n"
	case net.ParseIP(host) != nil:
		return "    Le dashboard est réglé sur " + login + ", mais une passkey ne vaut pas pour une adresse IP.\n" + viaTunnel
	}
	return "    Le dashboard est réglé sur " + login + ", mais une passkey demande HTTPS.\n" + viaTunnel
}

const pasteCode = "collez ce code et suivez le navigateur"

// listenHelp : où le dashboard répond, quand aucune adresse n'est réglée.
func listenHelp(listen, port string) string {
	if isLoopback(listen) {
		return "    Le dashboard n'écoute que sur ce serveur (" + listen + ").\n"
	}
	at := "http://" + listen
	if host, _, err := net.SplitHostPort(listen); err == nil {
		if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
			at = "http://<adresse du serveur>:" + port
		}
	}
	return "    Le dashboard répond sur " + at + ", en clair : une passkey ne s'y enregistre pas.\n"
}

// tunnelTarget : où le tunnel SSH doit aboutir, vu du serveur, pour joindre le dashboard. Une
// écoute sur une adresse précise (VPN, réseau privé) ne répond pas sur localhost : le tunnel
// vise alors cette adresse. Le navigateur, lui, ouvre toujours http://localhost:<port>.
func tunnelTarget(listen string) (target, port string) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		port = "8484"
	}
	ip := net.ParseIP(host)
	switch {
	case host == "" || host == hostLocal || (ip != nil && (ip.IsUnspecified() || ip.Equal(net.IPv4(127, 0, 0, 1)))):
		return hostLocal, port // toutes les adresses, ou la boucle locale IPv4
	case ip != nil && ip.To4() == nil:
		return "[" + host + "]", port // IPv6 (::1 compris), entre crochets pour ssh -L
	}
	return host, port
}

// passkeyList affiche les passkeys enregistrées.
func passkeyList(ctx context.Context, st *store.Store) error {
	ps, err := st.Passkeys(ctx)
	if err != nil {
		return err
	}
	if len(ps) == 0 {
		fmt.Println("Aucune passkey enregistrée.")
		return nil
	}
	for _, p := range ps {
		used := "jamais utilisée"
		if !p.LastUsed.IsZero() {
			used = "utilisée le " + p.LastUsed.Local().Format("02/01 15:04")
		}
		name := p.Name
		switch {
		case p.Folder != "":
			name += " (lecture, dossier " + p.Folder + ")"
		case p.Reader():
			name += " (lecture)"
		}
		fmt.Printf("%-10s %-30s %-28s ajoutée le %s, %s\n", p.ID, name, p.RPID, p.CreatedAt.Local().Format("02/01/2006"), used)
	}
	return nil
}

// passkeySessions liste les sessions ouvertes du dashboard, ou en ferme : une passkey perdue
// ou volée se révoque (passkey revoke), et --close-all ferme tout ce qui reste ouvert.
func passkeySessions(ctx context.Context, st *store.Store, args []string, usage error) error {
	switch {
	case len(args) == 0:
		return printSessions(ctx, st)
	case len(args) == 1 && args[0] == "--close-all":
		n, err := st.CloseOtherWebSessions(ctx, "")
		if err != nil {
			return err
		}
		fmt.Printf("%d %s.\n", n, map[bool]string{true: "session fermée", false: "sessions fermées"}[n == 1])
		return nil
	case len(args) == 2 && args[0] == "--close":
		if err := st.CloseWebSession(ctx, args[1]); err != nil {
			return fmt.Errorf("session %s: %w", args[1], err)
		}
		fmt.Printf("Session %s fermée.\n", args[1])
		return nil
	}
	return usage
}

// printSessions affiche les sessions ouvertes du dashboard.
func printSessions(ctx context.Context, st *store.Store) error {
	ss, err := st.WebSessions(ctx)
	if err != nil {
		return err
	}
	if len(ss) == 0 {
		fmt.Println("Aucune session ouverte.")
	}
	for _, w := range ss {
		by := "mot de passe"
		if w.Method == store.SessionPasskey {
			by = "passkey " + cmp.Or(w.PasskeyName, w.PasskeyID)
		}
		fmt.Printf("%-16s %-30s depuis %-20s ouverte le %s, vue le %s\n", w.ID, by, w.RemoteAddr,
			w.CreatedAt.Local().Format("02/01 15:04"), w.LastSeen.Local().Format("02/01 15:04"))
	}
	return nil
}
