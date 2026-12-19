package settings

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/notify"
)

// keyValidators : les champs dont la valeur suit une règle propre, avant celle de leur genre.
var keyValidators = map[string]func(string) (string, error){
	keyPRInterval:     durationOrOff(5*time.Minute, "durée illisible (exemples : 1h, 30m) ou off", "au moins 5 minutes"),
	keyIntrusionEvery: durationOrOff(time.Hour, "durée illisible (exemples : 24h, 12h) ou off", "au moins 1 heure"),
	keyIntrusionHour:  validateHour,
	keyWebhooks:       validateWebhooks,
	keyRepos:          validateRepoLines,
	keyRepoMap:        validateRepoMap,
	keyHostCommands:   validateHostCommands,
	keyFeeds:          validateFeeds,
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
		lines[i] = h.Kind + ":" + h.URL
	}
	return strings.Join(lines, "\n"), nil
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
			return "", fmt.Errorf("une règle par ligne, sous la forme dépôt:préfixe=motif : %q", l)
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n"), nil
}

// validateHostCommands : une ligne par machine, nom=commande ; les commentaires sont gardés.
func validateHostCommands(v string) (string, error) {
	for _, l := range splitLines(v) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if t, c, ok := strings.Cut(l, "="); !ok || strings.TrimSpace(t) == "" || strings.TrimSpace(c) == "" {
			return "", fmt.Errorf("une ligne par machine, sous la forme nom=commande : %q", l)
		}
	}
	return strings.Join(splitLines(v), "\n"), nil
}

// validateFeeds : des adresses http(s), une par ligne.
func validateFeeds(v string) (string, error) {
	var lines []string
	for _, l := range strings.Fields(v) {
		if !httpURL(l) {
			return "", fmt.Errorf("adresse http(s) attendue : %q", l)
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "\n"), nil
}

func httpURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}
