package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/link"
	"github.com/LightInn/argonis/internal/remote"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/web"

	qrcode "github.com/skip2/go-qrcode"
)

// Sous-commandes communes à argonis device et argonis node.
const (
	actionList   = "list"
	actionRevoke = "revoke"
)

func runDevice(ctx context.Context, args []string) (err error) {
	usage := errors.New("usage : argonis device list | argonis device pair [--dossier nom] | argonis device revoke <id>")
	if len(args) == 0 {
		return usage
	}
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	switch args[0] {
	case actionList:
		return deviceList(ctx, st)
	case "pair":
		switch {
		case len(args) == 1:
			return devicePair(ctx, cfg, st, "")
		case len(args) == 3 && args[1] == "--dossier" && args[2] != "":
			return devicePair(ctx, cfg, st, args[2])
		}
		return usage
	case "approve", actionRevoke:
		if len(args) != 2 {
			return usage
		}
		return deviceStatus(ctx, st, args[0], args[1])
	}
	return usage
}

// deviceList affiche les appareils appairés.
func deviceList(ctx context.Context, st *store.Store) error {
	ds, err := st.Devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range ds {
		key := "post-quantique"
		if !d.PostQuantum {
			key = "X25519"
		}
		scope := ""
		if d.Folder != "" {
			scope = " · lecture, dossier " + d.Folder
		}
		fmt.Printf("%-24s %-30s %-9s %-15s code %s%s\n", d.ID, d.Name, d.Status, key, d.Verification, scope)
	}
	return nil
}

// devicePair affiche le QR code d'appairage, à usage unique. Avec un dossier, l'appareil ne lira
// que les cibles de ce dossier et ne pourra rien modifier.
func devicePair(ctx context.Context, cfg config.Config, st *store.Store, folder string) error {
	if cfg.APIListen == "" {
		return errors.New("API des appareils désactivée : définissez ARGONIS_API_LISTEN dans /etc/argonis/argonis.env")
	}
	pin, err := link.ReadFingerprint(cfg.TLSDir)
	if err != nil {
		return fmt.Errorf("certificat introuvable (%w) : démarrez d'abord argonis-web", err)
	}
	if err := checkFolderExists(ctx, st, folder); err != nil {
		return err
	}
	code, exp, err := st.CreatePairCodeFor(ctx, folder)
	if err != nil {
		return err
	}
	l := remote.PairLink(apiURL(cfg), pin, code, cfg.NodeName)
	q, err := qrcode.New(l, qrcode.Low)
	if err != nil {
		return err
	}
	fmt.Println(q.ToSmallString(false))
	fmt.Printf("%s\n\nUsage unique, valable jusqu'à %s. Confirmez ensuite l'appareil dans le dashboard ou avec :\n  argonis device approve <id>\n",
		l, exp.Local().Format("15:04"))
	return nil
}

// deviceStatus approuve ou révoque un appareil.
func deviceStatus(ctx context.Context, st *store.Store, action, id string) error {
	status := store.DeviceApproved
	if action == actionRevoke {
		status = store.DeviceRevoked
	}
	if err := st.SetDeviceStatus(ctx, id, status); err != nil {
		return err
	}
	fmt.Printf("Appareil %s : %s.\n", id, status)
	return nil
}

func runToken(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	ttl := fs.Duration("ttl", time.Hour, "durée de validité")
	_ = fs.Parse(args)
	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	if cfg.IngestListen == "" {
		return errors.New("réception des secondaires désactivée : définissez ARGONIS_INGEST_LISTEN dans /etc/argonis/argonis.env")
	}
	pin, err := link.ReadFingerprint(cfg.TLSDir)
	if err != nil {
		return fmt.Errorf("certificat introuvable (%w) : démarrez d'abord argonis-web", err)
	}
	secret, exp, err := st.CreateJoinToken(ctx, *ttl)
	if err != nil {
		return err
	}
	t := link.Token{Pin: pin, Secret: secret, URL: cfg.PublicURL}
	fmt.Printf("    Jeton valable jusqu'au %s, réutilisable jusque-là :\n\n      %s\n\n", exp.Local().Format("02/01/2006 15:04"), t.String())
	fmt.Printf("    Sur la machine à ajouter, lancez l'installation et collez ce jeton :\n\n      curl -fsSL %s | sudo sh\n\n", web.InstallScript)
	if cfg.PublicURL == "" {
		fmt.Printf("    ARGONIS_PUBLIC_URL n'est pas défini : l'assistant demandera l'adresse du principal (%s).\n", publicURL(cfg))
	}
	return nil
}

func runNode(ctx context.Context, args []string) (err error) {
	usage := errors.New("usage : argonis node list | argonis node revoke <nom>")
	if len(args) == 0 {
		return usage
	}
	_, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	switch args[0] {
	case actionList:
		return nodeList(ctx, st)
	case actionRevoke:
		if len(args) != 2 {
			return usage
		}
		if err := st.RevokeNode(ctx, args[1]); err != nil {
			return fmt.Errorf("révocation de %s: %w", args[1], err)
		}
		fmt.Printf("%s révoquée : ses envois sont refusés et ses cibles retirées.\n", args[1])
		return nil
	}
	return usage
}

// nodeList affiche les machines enregistrées et leur état.
func nodeList(ctx context.Context, st *store.Store) error {
	nodes, err := st.Nodes(ctx, store.WholeFleet)
	if err != nil {
		return err
	}
	now := time.Now()
	for _, n := range nodes {
		seen := "jamais"
		if !n.LastSeen.IsZero() {
			seen = n.LastSeen.Local().Format("02/01 15:04")
		}
		fmt.Printf("%-30s %-10s %-12s dernier envoi %-12s %d cibles  %s\n", n.Name, n.Role, nodeState(n, now), seen, n.Targets, n.Version)
	}
	return nil
}

// nodeState : ok, révoquée ou silencieuse.
func nodeState(n store.Node, now time.Time) string {
	switch {
	case n.Revoked:
		return "révoquée"
	case n.Silent(now):
		return "silencieuse"
	}
	return "ok"
}
