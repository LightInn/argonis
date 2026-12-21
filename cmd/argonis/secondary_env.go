package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/ingest"
	"github.com/LightInn/argonis/internal/link"
)

// Un secondaire sans fichier de configuration : le pod du chart en mode secondaire. Tout vient
// de l'environnement, rien n'est écrit avant « secondary run » :
//   - ARGONIS_JOIN_TOKEN, le jeton d'ajout créé par le principal, donne son empreinte et, s'il la
//     porte, son adresse ;
//   - ARGONIS_PRIMARY_URL remplace cette adresse (celle du principal vue de ce cluster) ;
//   - ARGONIS_NODE_KEY, la clé de ce secondaire (un Secret monté), est son identité.
//
// Le secondaire s'enregistre au premier démarrage. Ensuite sa clé suffit : le jeton, valable une
// heure, n'est plus demandé, et un pod recréé reprend sans rien changer.

// envJoinToken : la variable du jeton d'ajout.
const envJoinToken = "ARGONIS_JOIN_TOKEN" //nolint:gosec // G101 : le nom de la variable, pas son contenu

// joinFromEnv complète la configuration d'un secondaire par le jeton d'ajout de l'environnement et
// renvoie le secret du jeton. "" : pas de jeton, ou configuration déjà écrite par secondary join
// (son empreinte l'emporte : le jeton ne sert alors à rien).
func joinFromEnv(cfg *config.Config) (string, error) {
	raw := strings.TrimSpace(os.Getenv(envJoinToken))
	if raw == "" || cfg.PrimaryPin != "" {
		return "", nil
	}
	tok, err := link.ParseToken(raw)
	if err != nil {
		return "", fmt.Errorf("%s : %w", envJoinToken, err)
	}
	cfg.PrimaryPin = tok.Pin
	cfg.PrimaryURL = strings.TrimRight(cmp.Or(cfg.PrimaryURL, tok.URL), "/")
	switch {
	case cfg.PrimaryURL == "":
		return "", errors.New("le jeton ne porte pas l'adresse du principal : donnez-la (join.url du chart, ARGONIS_PRIMARY_URL), par exemple https://argonis.exemple.org:8485")
	case !strings.HasPrefix(cfg.PrimaryURL, "https://"):
		return "", fmt.Errorf("l'adresse du principal doit commencer par https:// (reçu %q)", cfg.PrimaryURL)
	case !ingest.ValidNodeName(cfg.NodeName):
		return "", fmt.Errorf("nom de machine invalide : %q (clusterName du chart, ARGONIS_NODE_NAME)", cfg.NodeName)
	}
	return tok.Secret, nil
}

// ensureJoined enregistre le secondaire auprès du principal s'il ne le connaît pas : premier
// démarrage, ou machine supprimée de son dashboard. Une machine connue ne refait rien.
func ensureJoined(ctx context.Context, c *link.Client, secret string) error {
	_, err := c.Missing(ctx, nil)
	if err == nil {
		return nil
	}
	var he *link.HTTPError
	if !errors.As(err, &he) || he.Code != http.StatusUnauthorized {
		return fmt.Errorf("principal %s injoignable ou certificat inattendu : %w (adresse joignable depuis ce cluster ? port ouvert ?)", c.BaseURL, err)
	}
	if err := c.Join(ctx, secret, version); err != nil {
		if errors.As(err, &he) {
			switch he.Code {
			case http.StatusForbidden:
				return fmt.Errorf("jeton d'ajout refusé (il expire au bout d'une heure) : créez-en un dans le dashboard du principal (Réglages, Machines, « Ajouter une machine ») et donnez-le au chart (helm upgrade … --reuse-values --set join.token=<jeton>) : %w", err)
			case http.StatusGone:
				return fmt.Errorf("%q a été révoquée dans le dashboard du principal après la création de ce jeton : elle ne revient pas seule. Pour la rétablir, créez un nouveau jeton (Réglages, Machines, « Ajouter une machine ») et donnez-le au chart (helm upgrade … --reuse-values --set join.token=<jeton>) : %w", c.Node, err)
			case http.StatusConflict:
				return fmt.Errorf("le principal connaît déjà %q avec une autre clé (clé de ce secondaire régénérée ?) : supprimez cette machine dans son dashboard, ou choisissez un autre clusterName : %w", c.Node, err)
			}
		}
		return fmt.Errorf("enregistrement auprès de %s : %w", c.BaseURL, err)
	}
	slog.Info("secondaire enregistré auprès du principal", "machine", c.Node, "principal", c.BaseURL)
	return nil
}
