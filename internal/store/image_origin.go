package store

import (
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// D'où une image est construite : ses étiquettes OCI org.opencontainers.image.source (le dépôt)
// et org.opencontainers.image.revision (le commit), lues à l'inventaire de l'image et gardées avec
// sa source. Les gestes de reconstruction et de fin de support les disent pour chaque image, avec
// le dossier qui la porte (ActionBuild).

// SetImageOrigin enregistre le dépôt et le commit d'où l'image de la source est construite. Les
// valeurs viennent de l'image (et d'un secondaire) : une valeur qui ne ressemble pas à un dépôt ou
// à un commit est ignorée. Sans changement, rien n'est écrit.
func (s *Store) SetImageOrigin(ctx context.Context, source, origin, revision string) error {
	origin, revision = cleanOrigin(origin), cleanRevision(revision)
	res, err := s.exec(ctx, `UPDATE sources SET origin = ?, revision = ? WHERE id = ? AND (origin <> ? OR revision <> ?)`,
		origin, revision, source, origin, revision)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.TouchData(ctx)
	}
	return nil
}

// cleanOrigin : la source telle qu'écrite (« https://forge.exemple.fr/paiement/api »), "" si elle
// ne ressemble pas à l'adresse d'un dépôt (espace, caractère de contrôle, trop longue).
func cleanOrigin(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 300 || strings.ContainsAny(v, "\"<>\\") || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return ""
	}
	if RepoWebURL(v) == "" {
		return ""
	}
	return v
}

// cleanRevision : un commit (chiffres hexadécimaux, ou une étiquette de version), "" sinon.
func cleanRevision(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 64 || strings.Trim(v, "0123456789abcdefABCDEFghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ._-") != "" {
		return ""
	}
	return v
}

// RepoWebURL : l'adresse web (https) d'une source d'image : « https://hôte/chemin » pour une
// adresse http(s), ssh (« git@hôte:chemin ») ou nue (« hôte.tld/chemin ») ; "" sinon.
func RepoWebURL(s string) string {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "git@"):
		host, p, ok := strings.Cut(strings.TrimPrefix(s, "git@"), ":")
		if !ok {
			return ""
		}
		s = host + "/" + p
	case strings.HasPrefix(s, "https://"), strings.HasPrefix(s, "http://"), strings.HasPrefix(s, "git+https://"):
		s = s[strings.Index(s, "://")+3:]
	case strings.Contains(s, "://"):
		return "" // ftp, file, javascript… : pas une page à ouvrir
	}
	if at := strings.IndexByte(s, '@'); at >= 0 && at < strings.IndexByte(s+"/", '/') {
		s = s[at+1:] // identifiant dans l'adresse
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	host, p, ok := strings.Cut(s, "/")
	if !ok || p == "" || strings.HasPrefix(p, "/") || !repoHost.MatchString(host) {
		return ""
	}
	return "https://" + host + "/" + p
}

// repoHost : un nom d'hôte à points, et son port s'il en a un (« forge.exemple.fr:3000 ») ; pas
// « javascript:alert(1) » ni « https: », que le texte du geste montrerait comme un dépôt.
var repoHost = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d{1,5})?$`)

// RepoDisplay : la source d'une image comme on la lit, « forge.exemple.fr/paiement/api ».
func RepoDisplay(s string) string {
	return strings.TrimPrefix(RepoWebURL(s), "https://")
}

// startCmd : la commande d'un conteneur, telle qu'enregistrée (targets.start_cmd).
type startCmd struct {
	Command []string `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
}

// maxStartArgs borne une commande enregistrée (arguments, et chacun à 500 caractères).
const maxStartArgs = 64

func clipArgs(a []string) []string {
	if len(a) > maxStartArgs {
		a = a[:maxStartArgs]
	}
	out := make([]string, len(a))
	for i, s := range a {
		if len(s) > 500 {
			s = s[:500]
		}
		out[i] = s
	}
	return out
}

// startCmdJSON : "" quand le conteneur lance la commande de son image.
func startCmdJSON(command, args []string) string {
	if command == nil && args == nil {
		return ""
	}
	b, _ := json.Marshal(startCmd{clipArgs(command), clipArgs(args)}) // des chaînes : jamais d'erreur
	return string(b)
}

func parseStartCmd(s string) (command, args []string) {
	if s == "" {
		return nil, nil
	}
	var c startCmd
	if json.Unmarshal([]byte(s), &c) != nil {
		return nil, nil
	}
	return c.Command, c.Args
}

// SetImageStart enregistre ce que l'image d'une source lance par défaut (nil : inconnu).
// Comme SetImageOrigin, après l'inventaire de ses paquets.
func (s *Store) SetImageStart(ctx context.Context, source string, start *report.ImageStart) error {
	v := ""
	if start != nil {
		c := *start
		c.Entrypoint, c.Cmd = clipArgs(c.Entrypoint), clipArgs(c.Cmd)
		if len(c.WorkDir) > 500 {
			c.WorkDir = c.WorkDir[:500]
		}
		c.Scripts = clipScripts(c.Scripts)
		b, _ := json.Marshal(c) // des chaînes : jamais d'erreur
		v = string(b)
	}
	res, err := s.exec(ctx, `UPDATE sources SET start=? WHERE id=? AND start<>?`, v, source, v)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		s.TouchData(ctx)
	}
	return nil
}

// clipScripts borne les scripts reçus (d'un secondaire aussi) : 64 au plus, dans l'ordre des
// noms, chacun à 500 caractères.
func clipScripts(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	names := slices.Sorted(maps.Keys(m))
	out := map[string]string{}
	for _, k := range names {
		if len(out) == maxStartArgs {
			break
		}
		v := m[k]
		if len(v) > 500 {
			v = v[:500]
		}
		out[k] = v
	}
	return out
}

// startOf : la commande que lance un conteneur, scripts de package.json dépliés (voir
// relevance.StartCommand) ; "" : inconnue.
func startOf(image string, command, args []string) string {
	var st report.ImageStart
	if image != "" && json.Unmarshal([]byte(image), &st) != nil {
		return ""
	}
	return relevance.StartCommand(st.Entrypoint, st.Cmd, command, args, st.Scripts)
}
