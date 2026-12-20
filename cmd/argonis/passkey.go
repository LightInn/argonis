package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/store"
)

// runPasskey gère les passkeys du dashboard : un code à usage unique pour en enregistrer une
// (la première ne peut pas l'être autrement), leur liste et leur révocation.
func runPasskey(ctx context.Context, args []string) (err error) {
	usage := errors.New("usage : argonis passkey add [--lecture] | list | revoke <id> | sessions [--close <id> | --close-all]")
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
		switch {
		case len(args) == 1:
			return passkeyAdd(ctx, cfg, st, store.RoleAdmin)
		case len(args) == 2 && args[1] == "--lecture":
			return passkeyAdd(ctx, cfg, st, store.RoleReader)
		}
		return usage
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

// passkeyAdd émet le code et dit où le saisir. Avec role RoleReader, la passkey enregistrée ne
// donnera qu'un accès en lecture (un collègue).
func passkeyAdd(ctx context.Context, cfg config.Config, st *store.Store, role string) error {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Conseil : lancez cette commande en root (sudo) ; seul l'administrateur du serveur doit pouvoir émettre ces codes.")
	}
	code, exp, err := st.CreatePasskeyCodeFor(ctx, store.PasskeyCodeTTL, role)
	if err != nil {
		return err
	}
	what := "d'une passkey"
	if role == store.RoleReader {
		what = "d'une passkey en lecture seule (sans réglages ni suivi, aucune modification)"
	}
	fmt.Printf("    Code d'enregistrement %s, à usage unique, valable jusqu'à %s :\n\n      %s\n\n", what, exp.Local().Format("15:04"), code)
	fmt.Printf("    Ouvrez la page de connexion du dashboard, collez ce code et suivez le navigateur :\n\n      %s\n\n", loginURL(cfg))
	fmt.Println("    Les passkeys demandent HTTPS et un nom de domaine stable (ARGONIS_DASHBOARD_URL), ou http://localhost par un tunnel SSH.")
	return nil
}

// loginURL : l'adresse de la page de connexion, d'après ce que la configuration en dit.
func loginURL(cfg config.Config) string {
	for _, base := range []string{cfg.DashboardURL, cfg.PublicURL} {
		if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
			return "https://" + u.Host + "/connexion"
		}
	}
	target, port := tunnelTarget(cfg.Listen)
	return "http://localhost:" + port + "/connexion (tunnel SSH : ssh -L " + port + ":" + target + ":" + port + " serveur)"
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
		if p.Reader() {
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
