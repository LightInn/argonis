package settings

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/notify"
)

// binding relie un réglage à son champ de la configuration : get lit la valeur effective
// (telle que l'affiche l'interface), set y pose la valeur enregistrée.
type binding struct {
	get func(c *config.Config) string
	set func(c *config.Config, base config.Config, s string) error
}

// bindings : un réglage par clé de Fields.
var bindings = map[string]binding{
	keyWebhooks:               added(func(c *config.Config) *string { return &c.Webhooks }),
	"alerts.min":              text(func(c *config.Config) *string { return &c.NotifyMin }),
	"alerts.patch":            flag(func(c *config.Config) *bool { return &c.NotifyPatch }),
	"alerts.dashboard_url":    text(func(c *config.Config) *string { return &c.DashboardURL }),
	keyReport:                 flag(func(c *config.Config) *bool { return &c.Report }),
	keyReportDay:              text(func(c *config.Config) *string { return &c.ReportDay }),
	keyReportHour:             hour(func(c *config.Config) *int { return &c.ReportHour }),
	keyReportHook:             text(func(c *config.Config) *string { return &c.ReportWebhook }),
	keyCoolifyURL:             text(func(c *config.Config) *string { return &c.CoolifyURL }),
	keyCoolifyToken:           text(func(c *config.Config) *string { return &c.CoolifyToken }),
	keyCoolifyDeployToken:     text(func(c *config.Config) *string { return &c.CoolifyDeployToken }),
	keyCoolifyDeploy:          flag(func(c *config.Config) *bool { return &c.CoolifyDeploy }),
	keyProxmoxToken:           text(func(c *config.Config) *string { return &c.ProxmoxToken }),
	keyProxmoxIgnore:          text(func(c *config.Config) *string { return &c.ProxmoxIgnore }),
	"connectors.osv_url":      unlessEmpty(text(func(c *config.Config) *string { return &c.OSVURL })),
	"connectors.kev":          feed(func(c *config.Config) *string { return &c.KEVURL }),
	"connectors.epss":         feed(func(c *config.Config) *string { return &c.EPSSURL }),
	"connectors.nvd":          feed(func(c *config.Config) *string { return &c.NVDURL }),
	"connectors.eol":          feed(func(c *config.Config) *string { return &c.EOLURL }),
	"connectors.debian":       feed(func(c *config.Config) *string { return &c.DebianURL }),
	"connectors.ubuntu":       feed(func(c *config.Config) *string { return &c.UbuntuURL }),
	keyFeeds:                  added(func(c *config.Config) *string { return &c.Feeds }),
	keyHostCommands:           lines(func(c *config.Config) *string { return &c.HostCommands }),
	keyOwnImages:              ownImages(),
	"connectors.github_token": text(func(c *config.Config) *string { return &c.GitHubReadToken }),
	keyGitHubWrite:            text(func(c *config.Config) *string { return &c.GitHubWriteToken }),
	keyForge:                  text(func(c *config.Config) *string { return &c.Forge }),
	keyForgeURL:               text(func(c *config.Config) *string { return &c.ForgeURL }),
	keyForgeToken:             text(func(c *config.Config) *string { return &c.ForgeToken }),
	keyOpenPR:                 flag(func(c *config.Config) *bool { return &c.OpenPR }),
	keyRepos:                  masked(lines(func(c *config.Config) *string { return &c.BumpRepos })),
	keyRepoMap:                lines(func(c *config.Config) *string { return &c.RepoMap }),
	KeyFolders:                lines(func(c *config.Config) *string { return &c.Folders }),
	KeyLabels:                 lines(func(c *config.Config) *string { return &c.Labels }),
	keyPRInterval:             every(keyPRInterval, func(c *config.Config) *time.Duration { return &c.PRInterval }, 5*time.Minute, true),
	keyIntrusionEvery:         every(keyIntrusionEvery, func(c *config.Config) *time.Duration { return &c.IntrusionEvery }, time.Hour, true),
	keyIntrusionHour:          hour(func(c *config.Config) *int { return &c.IntrusionHour }),
	"intrusion.alert_min":     text(func(c *config.Config) *string { return &c.IntrusionAlertMin }),
	keyScanInterval:           every(keyScanInterval, func(c *config.Config) *time.Duration { return &c.ScanInterval }, time.Minute, false),
	keyMatchInterval:          every(keyMatchInterval, func(c *config.Config) *time.Duration { return &c.MatchInterval }, time.Minute, false),
	"updates.auto":            flag(func(c *config.Config) *bool { return &c.AutoUpdate }),
	"updates.check":           flag(func(c *config.Config) *bool { return &c.VersionCheck }),
	"display.sober":           flag(func(c *config.Config) *bool { return &c.Sober }),
}

// Effective superpose les réglages enregistrés à la configuration de l'environnement.
func Effective(base config.Config, v Values) (config.Config, error) {
	c := base
	for _, f := range Fields { // dans l'ordre des champs : la première erreur signalée est stable
		s, ok := v[f.Key]
		b, bound := bindings[f.Key]
		if !ok || !bound {
			continue
		}
		if err := b.set(&c, base, s); err != nil {
			return c, err
		}
	}
	if (c.CoolifyURL == "") != (c.CoolifyToken == "") {
		return c, errors.New("Coolify : l'adresse et le jeton vont ensemble")
	}
	if _, err := notify.ParseHooks(c.Webhooks); err != nil {
		return c, err
	}
	return c, nil
}

func valueOf(key string, c config.Config) string {
	b, ok := bindings[key]
	if !ok {
		return ""
	}
	return b.get(&c)
}

// text : une valeur prise telle quelle.
func text(p func(*config.Config) *string) binding {
	return binding{
		get: func(c *config.Config) string { return *p(c) },
		set: func(c *config.Config, _ config.Config, s string) error { *p(c) = s; return nil },
	}
}

// unlessEmpty : une valeur vide garde celle de l'environnement.
func unlessEmpty(b binding) binding {
	set := b.set
	b.set = func(c *config.Config, base config.Config, s string) error {
		if s == "" {
			return nil
		}
		return set(c, base, s)
	}
	return b
}

// added : une liste qui s'ajoute à celle de l'environnement.
func added(p func(*config.Config) *string) binding {
	return binding{
		get: func(c *config.Config) string { return *p(c) },
		set: func(c *config.Config, base config.Config, s string) error {
			if s != "" {
				*p(c) = strings.TrimSpace(*p(&base) + "\n" + s)
			}
			return nil
		},
	}
}

// lines : une liste, une entrée non vide par ligne.
func lines(p func(*config.Config) *string) binding {
	return binding{
		get: func(c *config.Config) string { return *p(c) },
		set: func(c *config.Config, _ config.Config, s string) error {
			*p(c) = strings.Join(splitLines(s), "\n")
			return nil
		},
	}
}

// masked : la valeur affichée cache les identifiants des URL.
func masked(b binding) binding {
	get := b.get
	b.get = func(c *config.Config) string { return maskUserinfo(get(c)) }
	return b
}

// flag : un booléen écrit « true » ou « false ».
func flag(p func(*config.Config) *bool) binding {
	return binding{
		get: func(c *config.Config) string { return strconv.FormatBool(*p(c)) },
		set: func(c *config.Config, _ config.Config, s string) error { *p(c) = s == "true"; return nil },
	}
}

// feed : une source de données activée (adresse par défaut) ou coupée (off).
func feed(p func(*config.Config) *string) binding {
	return binding{
		get: func(c *config.Config) string { return strconv.FormatBool(*p(c) != valueOff) },
		set: func(c *config.Config, _ config.Config, s string) error { *p(c) = offIf(s); return nil },
	}
}

// every : une durée d'au moins floor ; si off, « off » la coupe (durée nulle).
func every(key string, p func(*config.Config) *time.Duration, floor time.Duration, off bool) binding {
	return binding{
		get: func(c *config.Config) string {
			if off && *p(c) == 0 {
				return valueOff
			}
			return p(c).String()
		},
		set: func(c *config.Config, _ config.Config, s string) error {
			if off && s == valueOff {
				*p(c) = 0
				return nil
			}
			d, err := time.ParseDuration(s)
			if err != nil || d < floor {
				return fmt.Errorf("%s : durée invalide", key)
			}
			*p(c) = d
			return nil
		},
	}
}

// ownImages : motifs des images développées, réunis à ceux de l'environnement.
func ownImages() binding {
	return binding{
		get: func(c *config.Config) string { return mergePatterns(c.OwnImages, "") },
		set: func(c *config.Config, base config.Config, s string) error {
			c.OwnImages = mergePatterns(base.OwnImages, s)
			return nil
		},
	}
}

// hour : une heure de 0 à 23.
func hour(p func(*config.Config) *int) binding {
	return binding{
		get: func(c *config.Config) string { return strconv.Itoa(*p(c)) },
		set: func(c *config.Config, _ config.Config, s string) error {
			h, err := strconv.Atoi(s)
			if err != nil || h < 0 || h > 23 {
				return errors.New("heure invalide (0 à 23)")
			}
			*p(c) = h
			return nil
		},
	}
}
