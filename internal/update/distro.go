package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ChannelURLs : les serveurs de canaux de k3s et de RKE2, ceux que lit leur script
// d'installation (INSTALL_K3S_CHANNEL, INSTALL_RKE2_CHANNEL). Ils ne demandent aucun jeton.
var ChannelURLs = map[string]string{
	"k3s":  "https://update.k3s.io/v1-release/channels",
	"rke2": "https://update.rke2.io/v1-release/channels",
}

// Channels : la dernière version du canal stable et de chaque branche de Kubernetes
// (« 1.35 » → « v1.35.12+k3s1 »).
type Channels struct {
	Stable   string
	Branches map[string]string
}

// FetchChannels lit les canaux d'une distribution (k3s, rke2) à l'adresse url. Le jeton GitHub
// du client n'est pas envoyé : ce n'est pas GitHub.
func FetchChannels(ctx context.Context, url string) (Channels, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return Channels{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "argonis-update")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Channels{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Channels{}, fmt.Errorf("%s : HTTP %d", url, resp.StatusCode)
	}
	return parseChannels(io.LimitReader(resp.Body, 1<<20))
}

// parseChannels lit la réponse du serveur de canaux : {"data": [{"id": "v1.35", "latest": "v1.35.12+k3s1"}, …]}.
// Les canaux de test (« testing », « v1.35-testing ») et « latest » ne sont pas gardés.
func parseChannels(r io.Reader) (Channels, error) {
	var doc struct {
		Data []struct {
			ID     string `json:"id"`
			Latest string `json:"latest"`
		} `json:"data"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return Channels{}, fmt.Errorf("canaux illisibles : %w", err)
	}
	ch := Channels{Branches: map[string]string{}}
	for _, c := range doc.Data {
		switch {
		case c.Latest == "" || strings.HasSuffix(c.ID, "-testing"):
		case c.ID == "stable":
			ch.Stable = c.Latest
		case strings.HasPrefix(c.ID, "v") && strings.Count(c.ID, ".") == 1:
			ch.Branches[strings.TrimPrefix(c.ID, "v")] = c.Latest
		}
	}
	if ch.Stable == "" || len(ch.Branches) == 0 {
		return Channels{}, errors.New("canaux illisibles : ni canal stable ni branche")
	}
	return ch, nil
}
