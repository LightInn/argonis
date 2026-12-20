package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"golang.org/x/term"

	"github.com/LightInn/argonis/internal/settings"
)

// envSettingsKey : la clé des secrets d'une sauvegarde, pour un import sans fichier de clé.
const envSettingsKey = "ARGONIS_SETTINGS_KEY"

// recipients est l'option --recipient, répétable.
type recipients []string

func (r *recipients) String() string     { return strings.Join(*r, ",") }
func (r *recipients) Set(v string) error { *r = append(*r, v); return nil }

func settingsExport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fset := flag.NewFlagSet("argonis settings export", flag.ContinueOnError)
	output := fset.String("output", "", "fichier à écrire (par défaut : la sortie standard)")
	withSecrets := fset.Bool("secrets", false, "inclure les secrets, chiffrés par une clé age créée pour l'occasion (affichée une fois)")
	var to recipients
	fset.Var(&to, "recipient", "inclure les secrets, chiffrés pour cette clé publique age (age1…) ; répétable")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	rcpts, key, err := exportRecipients(to, *withSecrets)
	if err != nil {
		return err
	}

	_, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	v, err := settings.LoadReadable(ctx, st)
	if err != nil {
		return err
	}
	out, err := settings.Export(v, version, time.Now(), rcpts...)
	if err != nil {
		return err
	}
	if err := writeOutput(*output, out, stdout); err != nil {
		return err
	}
	switch {
	case key != nil:
		_, _ = fmt.Fprintf(stderr, "Secrets chiffrés. Clé pour les ouvrir, à garder à part (elle n'est écrite nulle part) :\n\n  %s\n\n"+
			"Sur le second serveur : sudo argonis settings import fichier.json (la clé y est demandée).\n", key)
	case len(rcpts) > 0:
		_, _ = fmt.Fprintln(stderr, "Secrets chiffrés pour les clés données.")
	default:
		_, _ = fmt.Fprintln(stderr, "Sans les secrets (jetons, destinations d'alerte) : --secrets pour les inclure, chiffrés.")
	}
	return nil
}

// exportRecipients : les clés publiques données, et celle créée pour l'occasion (--secrets).
func exportRecipients(to []string, generate bool) ([]age.Recipient, *age.HybridIdentity, error) {
	var rcpts []age.Recipient
	for _, s := range to {
		r, err := parseRecipient(strings.TrimSpace(s))
		if err != nil {
			return nil, nil, fmt.Errorf("--recipient %q : clé publique age attendue (age1…)", s)
		}
		rcpts = append(rcpts, r)
	}
	if !generate {
		return rcpts, nil, nil
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, nil, err
	}
	return append(rcpts, id.Recipient()), id, nil
}

// parseRecipient : une clé hybride (age1pq1…, résistante aux ordinateurs quantiques) ou une
// clé X25519 (age1…), encore la plus répandue.
func parseRecipient(s string) (age.Recipient, error) {
	if strings.HasPrefix(s, "age1pq1") {
		return age.ParseHybridRecipient(s)
	}
	return age.ParseX25519Recipient(s) //nolint:staticcheck // SA1019 : les clés age1… existantes restent acceptées
}

// writeOutput écrit la sauvegarde dans le fichier (lisible de root seul) ou sur la sortie.
func writeOutput(file string, out []byte, stdout io.Writer) error {
	if file == "" {
		_, err := stdout.Write(out)
		return err
	}
	return os.WriteFile(file, out, 0o600)
}

func settingsImport(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) error {
	fset := flag.NewFlagSet("argonis settings import", flag.ContinueOnError)
	keyFile := fset.String("key-file", "", "fichier de clés age qui ouvre les secrets (sinon : variable "+envSettingsKey+")")
	dry := fset.Bool("dry-run", false, "dire ce qui changerait, sans rien écrire")
	if err := fset.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fset.NArg() != 1 {
		return errors.New("argonis settings import fichier.json (ou - pour l'entrée standard)")
	}
	data, err := readInput(fset.Arg(0), stdin)
	if err != nil {
		return err
	}
	ids, err := importKeys(*keyFile, os.Getenv(envSettingsKey))
	if err != nil {
		return err
	}

	cfg, st, err := openStore(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	cur, err := settings.LoadReadable(ctx, st)
	if err != nil {
		return err
	}
	r, err := settings.ReadBackup(data, cur, ids...)
	if err == nil && r.Sealed {
		r, err = askKey(data, cur, r, stdout)
	}
	if err != nil {
		return err
	}
	if !*dry {
		if _, err := settings.Save(ctx, st, cfg, r.Change); err != nil {
			return err
		}
	}
	printRestore(stdout, r, *dry)
	return nil
}

// askKey demande la clé des secrets dans un terminal, sans écho (plutôt que de la laisser
// dans l'historique du shell) ; Entrée seule s'en passe.
func askKey(data []byte, cur settings.Values, r settings.Restore, stdout io.Writer) (settings.Restore, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return r, nil
	}
	_, _ = fmt.Fprint(stdout, "Clé des secrets (AGE-SECRET-KEY-…, affichée à l'export ; Entrée pour s'en passer) : ")
	raw, _ := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(stdout)
	key := strings.TrimSpace(string(raw))
	if key == "" {
		return r, nil
	}
	ids, err := importKeys("", key)
	if err != nil {
		return r, err
	}
	return settings.ReadBackup(data, cur, ids...)
}

func readInput(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(io.LimitReader(stdin, 4<<20))
	}
	return os.ReadFile(name)
}

// importKeys : les clés age du fichier donné, ou la clé donnée.
func importKeys(file, key string) ([]age.Identity, error) {
	var src io.Reader
	switch {
	case file != "":
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		src = f
	case key != "":
		src = strings.NewReader(key)
	default:
		return nil, nil
	}
	ids, err := age.ParseIdentities(src)
	if err != nil {
		return nil, errors.New("clé illisible : la clé affichée à l'export commence par AGE-SECRET-KEY-")
	}
	return ids, nil
}

func printRestore(w io.Writer, r settings.Restore, dry bool) {
	verb := "Réglages restaurés"
	if dry {
		verb = "Simulation, rien n'a été écrit. Seraient restaurés"
	}
	secrets := "aucun secret"
	switch {
	case r.Secrets == 1:
		secrets = "dont 1 secret"
	case r.Secrets > 1:
		secrets = fmt.Sprintf("dont %d secrets", r.Secrets)
	}
	_, _ = fmt.Fprintf(w, "%s : %d, %s.\n", verb, len(r.Change.Set), secrets)
	if len(r.Change.Clear) > 0 {
		_, _ = fmt.Fprintf(w, "Revenus à la valeur par défaut (absents de la sauvegarde) : %s.\n", strings.Join(r.Change.Clear, ", "))
	}
	if r.Sealed {
		_, _ = fmt.Fprintf(w, "Secrets chiffrés non lus : relancez dans un terminal pour coller leur clé, ou donnez-la par --key-file ou %s.\n", envSettingsKey)
	}
	if len(r.Missing) > 0 {
		_, _ = fmt.Fprintf(w, "Secrets à saisir à nouveau (Paramètres du dashboard) : %s.\n", strings.Join(r.Missing, ", "))
	}
	if len(r.Unknown) > 0 {
		_, _ = fmt.Fprintf(w, "Laissés de côté (inconnus de cette version) : %s.\n", strings.Join(r.Unknown, ", "))
	}
	if !dry {
		_, _ = fmt.Fprintln(w, "Le collecteur les applique dans les 10 secondes, sans redémarrage. Vérifiez l'adresse du dashboard si ce serveur en a une autre.")
	}
}
