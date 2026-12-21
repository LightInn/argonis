package coolify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Redéploiement d'une ressource, d'après la documentation de l'API de Coolify 4
// (coolify.io/docs/api-reference) :
//   - POST /api/v1/deploy?uuid=<ressource> demande le déploiement, avec un jeton qui a la
//     permission « deploy » (distincte de « write », qui ne déploie pas) ;
//   - la réponse liste deployments[] : message, resource_uuid, deployment_uuid ;
//   - GET /api/v1/deployments/<deployment_uuid> en donne l'état (champ status).
//
// La documentation ne liste pas les valeurs de status : seules finished, failed et
// cancelled… sont tenues pour finales, toute autre valeur pour un déploiement en cours.

// Deployment : un déploiement accepté par Coolify. UUID est vide quand Coolify n'en donne pas
// (son message dit alors ce qu'il a fait).
type Deployment struct {
	UUID    string
	Message string
}

// États finaux d'un déploiement (champ status de Coolify).
const (
	StatusFinished = "finished"
	StatusFailed   = "failed"
)

// Ended dit si l'état d'un déploiement est final, et s'il a réussi.
func Ended(status string) (ended, ok bool) {
	switch {
	case status == StatusFinished:
		return true, true
	case status == StatusFailed, strings.HasPrefix(status, "cancel"):
		return true, false
	}
	return false, false
}

// ErrNoStatus : Coolify ne suit pas ce déploiement (404 sur /deployments/<uuid>).
var ErrNoStatus = errors.New("coolify ne donne pas l'avancement de ce déploiement")

// Deploy demande le redéploiement d'une ressource (application, service ou base de données).
// rebuild : reconstruire sans cache (paramètre force, « Force rebuild (without cache) »).
func (c *Client) Deploy(ctx context.Context, uuid string, rebuild bool) (Deployment, error) {
	var out struct {
		Deployments []struct {
			Message        string `json:"message"`
			ResourceUUID   string `json:"resource_uuid"`
			DeploymentUUID string `json:"deployment_uuid"`
		} `json:"deployments"`
	}
	q := url.Values{"uuid": {uuid}}
	if rebuild {
		q.Set("force", "true")
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/deploy?"+q.Encode(), &out); err != nil {
		return Deployment{}, err
	}
	for _, d := range out.Deployments {
		if d.ResourceUUID == uuid || len(out.Deployments) == 1 {
			return Deployment{UUID: d.DeploymentUUID, Message: d.Message}, nil
		}
	}
	return Deployment{}, errors.New("coolify n'a lancé aucun déploiement pour cette ressource")
}

// DeploymentStatus lit l'état d'un déploiement (queued, in_progress, finished, failed…).
func (c *Client) DeploymentStatus(ctx context.Context, deployment string) (string, error) {
	var out struct {
		Status string `json:"status"`
	}
	err := c.call(ctx, http.MethodGet, "/api/v1/deployments/"+url.PathEscape(deployment), &out)
	var he *HTTPError
	if errors.As(err, &he) && he.Status == http.StatusNotFound {
		return "", ErrNoStatus
	}
	return out.Status, err
}

// HTTPError : une réponse de Coolify autre que 200, dite pour être corrigée.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string { return e.Message }

// call envoie une requête et lit sa réponse JSON. Le jeton n'apparaît dans aucun message.
func (c *Client) call(ctx context.Context, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("coolify injoignable : %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("coolify : %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return &HTTPError{Status: resp.StatusCode, Message: explain(resp.StatusCode, body)}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("coolify : réponse illisible : %w", err)
	}
	return nil
}

// explain dit quoi corriger d'après la réponse de Coolify (codes de sa documentation).
func explain(status int, body []byte) string {
	var m struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &m)
	why := ""
	if m.Message != "" {
		why = " (Coolify : " + Short(m.Message, 160) + ")"
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized:
		return "jeton de redéploiement refusé par Coolify : expiré, révoqué ou mal collé. Créez-en un (Keys & Tokens → API tokens, permission « deploy ») et collez-le dans Réglages → Connecteurs" + why
	case http.StatusForbidden:
		return "Coolify refuse : le jeton n'a pas la permission « deploy », ne couvre pas cette ressource, ou l'accès à l'API est fermé pour cette adresse" + why
	case http.StatusNotFound:
		return "ressource introuvable dans Coolify : supprimée ou recréée depuis la dernière analyse" + why
	case http.StatusMethodNotAllowed:
		return "cette version de Coolify ne connaît pas POST /api/v1/deploy : mettez Coolify à jour" + why
	case http.StatusTooManyRequests:
		return "Coolify limite les requêtes : réessayez dans une minute" + why
	}
	return fmt.Sprintf("Coolify répond HTTP %d", status) + why
}

// Short coupe un texte à n caractères.
func Short(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
