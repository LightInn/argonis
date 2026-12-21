package settings

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/notify"
	"github.com/LightInn/argonis/internal/store"
)

// keyValidators : les champs dont la valeur suit une règle propre, avant celle de leur genre.
var keyValidators = map[string]func(string) (string, error){
	keyPRInterval:     durationOrOff(5*time.Minute, "durée illisible (exemples : 1h, 30m) ou off", "au moins 5 minutes"),
	keyIntrusionEvery: durationOrOff(time.Hour, "durée illisible (exemples : 24h, 12h) ou off", "au moins 1 heure"),
	keyIntrusionHour:  validateHour,
	keyReportHour:     validateHour,
	keyReportHook:     validateWebhook,
	keyForgeURL:       validateForgeURL,
	keyWebhooks:       validateWebhooks,
	keyRepos:          validateRepoLines,
	keyRepoMap:        validateRepoMap,
	KeyFolders:        validateFleetRules,
	KeyLabels:         validateLabelRules,
	keyHostCommands:   validateHostCommands,
	keyFeeds:          validateFeeds,
	keyOwnImages:      validateImagePatterns,
}

// Validate contrôle et normalise la valeur d'un champ.
func Validate(f Field, v string) (string, error) {
	v = strings.TrimSpace(v)
	if check, ok := keyValidators[f.Key]; ok {
		return check(v)
	}
	switch f.Kind {
	case Bool:
		return validateBool(v)
	case Duration:
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", errors.New("durée illisible (exemples : 30m, 1h)")
		}
		if d < time.Minute {
			return "", errors.New("au moins 1 minute")
		}
		return d.String(), nil
	case Select:
		if slices.Contains(f.Options, v) {
			return v, nil
		}
		return "", fmt.Errorf("valeur parmi %s", strings.Join(f.Options, ", "))
	case List:
		return v, nil
	}
	if strings.HasSuffix(f.Key, "_url") && v != "" {
		if !httpURL(v) {
			return "", errors.New("adresse http(s) attendue")
		}
		return strings.TrimRight(v, "/"), nil
	}
	if len(v) > 4096 {
		return "", errors.New("trop long")
	}
	return v, nil
}

// durationOrOff : une durée d'au moins floor, ou off.
func durationOrOff(floor time.Duration, unreadable, tooShort string) func(string) (string, error) {
	return func(v string) (string, error) {
		if v == valueOff {
			return v, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", errors.New(unreadable)
		}
		if d < floor {
			return "", errors.New(tooShort)
		}
		return d.String(), nil
	}
}

func validateHour(v string) (string, error) {
	h, err := strconv.Atoi(v)
	if err != nil || h < 0 || h > 23 {
		return "", errors.New("heure entre 0 et 23")
	}
	return strconv.Itoa(h), nil
}

func validateBool(v string) (string, error) {
	switch strings.ToLower(v) {
	case "true", "1", "on", "oui":
		return "true", nil
	case "false", "0", valueOff, "non", "":
		return "false", nil
	}
	return "", errors.New("oui ou non attendu")
}

// validateWebhooks normalise les destinations en « type:adresse », une par ligne.
func validateWebhooks(v string) (string, error) {
	hooks, err := notify.ParseHooks(v)
	if err != nil {
		return "", err
	}
	lines := make([]string, len(hooks))
	for i, h := range hooks {
		lines[i] = h.String()
	}
	return strings.Join(lines, "\n"), nil
}

// validateWebhook : une seule destination, ou rien.
func validateWebhook(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	out, err := validateWebhooks(v)
	if err == nil && strings.Contains(out, "\n") {
		return "", errors.New("une seule destination")
	}
	return out, err
}

// validateRepoMap : une règle par ligne, dépôt:préfixe=motif ; les commentaires sont retirés.
func validateRepoMap(v string) (string, error) {
	var out []string
	for _, l := range splitLines(v) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		left, glob, ok := strings.Cut(l, "=")
		repo, _, ok2 := strings.Cut(left, ":")
		if !ok || !ok2 || strings.TrimSpace(repo) == "" || strings.TrimSpace(glob) == "" {
			return "", fmt.Errorf("%q : attendu dépôt:chemin=cible, par exemple infra:clusters/prod/=*prod*", l)
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n"), nil
}

// validateFleetRules : une règle par ligne, nom=motif,motif ; les commentaires sont gardés.
func validateFleetRules(v string) (string, error) { return validateRules(v, store.CheckFleetRule) }

// validateLabelRules : de même, et l'étiquette posée ne doit pas être une faute de frappe
// d'une famille connue (exposition:privé).
func validateLabelRules(v string) (string, error) { return validateRules(v, store.CheckLabelRule) }

func validateRules(v string, check func(string) error) (string, error) {
	ls := splitLines(v)
	for _, l := range ls {
		if err := check(l); err != nil {
			return "", fmt.Errorf("%q : %w", l, err)
		}
	}
	return strings.Join(ls, "\n"), nil
}

// validateHostCommands : une ligne par machine, nom=commande ; les commentaires sont gardés.
func validateHostCommands(v string) (string, error) {
	for _, l := range splitLines(v) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if t, c, ok := strings.Cut(l, "="); !ok || strings.TrimSpace(t) == "" || strings.TrimSpace(c) == "" {
			return "", fmt.Errorf("%q : attendu machine=commande, par exemple infra=./cli.sh update host", l)
		}
	}
	return strings.Join(splitLines(v), "\n"), nil
}

// validateFeeds : des adresses http(s), une par ligne.
func validateFeeds(v string) (string, error) {
	var lines []string
	for _, l := range strings.Fields(v) {
		if !httpURL(l) {
			return "", fmt.Errorf("%q : adresse http(s) d'un flux attendue, par exemple https://www.openwall.com/lists/oss-security/feed/", l)
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n"), nil
}

// validateForgeURL : l'adresse d'une forge, sans chemin d'API ni jeton (https://gitlab.com).
func validateForgeURL(v string) (string, error) {
	v = strings.TrimRight(strings.TrimSpace(v), "/")
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	switch {
	case err != nil || !httpURL(v):
		return "", errors.New("adresse https de la forge attendue, par exemple https://gitlab.com ou https://codeberg.org")
	case !forge.Secure(v):
		return "", errors.New("en http://, le jeton partirait en clair : donnez l'adresse https:// de la forge (seule une forge sur cette machine, http://localhost, est acceptée en http)")
	case u.User != nil:
		return "", errors.New("pas de jeton dans l'adresse : collez-le dans le champ du jeton")
	case strings.Contains(u.Path, "/api/"):
		return "", errors.New("l'adresse de la forge seule, sans /api/… (https://gitlab.com)")
	}
	return v, nil
}

func httpURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// validateImagePatterns : des motifs d'images (registre/projet/*), un par ligne, sans
// schéma ni tag.
func validateImagePatterns(v string) (string, error) {
	var out []string
	for _, p := range splitPatterns(v) {
		if registryOnly(p) {
			p += "/*" // « registry.local:5000 » : tout le registre
		}
		switch {
		case strings.Contains(p, "://"):
			return "", fmt.Errorf("%q : sans https://, par exemple %s", p, imageExample(p))
		case strings.ContainsAny(p, "@") || strings.LastIndex(p, ":") > strings.LastIndex(p, "/"):
			return "", fmt.Errorf("%q : sans tag ni condensat, par exemple %s", p, imageExample(p))
		}
		if _, err := path.Match(p, ""); err != nil {
			return "", fmt.Errorf("%q : motif illisible (seuls * et ? sont reconnus)", p)
		}
		out = append(out, p)
	}
	return mergePatterns(strings.Join(out, "\n"), ""), nil
}

// registryOnly : un registre seul, sans chemin (« registry.local:5000 », « harbor.exemple.fr »).
// Une image avec son tag (« nginx:1.25 », « redis:7 ») n'en est pas un : l'hôte doit être
// localhost, une adresse IP ou un nom de domaine, et le port un nombre.
func registryOnly(p string) bool {
	if strings.ContainsAny(p, "/*") || strings.Contains(p, "://") {
		return false
	}
	host, port, hasPort := strings.Cut(p, ":")
	if hasPort {
		if n, err := strconv.Atoi(port); err != nil || n <= 0 || n > 65535 {
			return false
		}
	}
	return host == "localhost" || net.ParseIP(host) != nil || domainName(host)
}

// domainName : un nom à points dont la dernière partie est faite de lettres
// (« python3.12 » n'en est pas un).
func domainName(host string) bool {
	dot := strings.LastIndex(host, ".")
	if dot <= 0 || dot == len(host)-1 {
		return false
	}
	return !strings.ContainsFunc(host[dot+1:], func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

// imageExample : le motif que la saisie voulait sans doute dire.
func imageExample(p string) string {
	if _, rest, ok := strings.Cut(p, "://"); ok {
		p = rest
	}
	if pre := imagePrefix(p); pre != "" {
		return pre
	}
	return "harbor.exemple.fr/projet/*"
}
