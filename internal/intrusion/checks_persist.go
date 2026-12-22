package intrusion

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var cronEnv = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)

// CheckCron suit les tâches planifiées et signale celles qui lancent un fichier temporaire ou caché.
var CheckCron = Check{ID: "cron", Removal: true, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	paths := []string{"/etc/crontab"}
	for _, d := range []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron/crontabs"} {
		names, err := listDir(ctx, e, d)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			paths = append(paths, d+"/"+n)
		}
	}
	return contentChecks(ctx, e, "cron", "cron:", "cronexec:", "Tâche planifiée : ", paths, func(path, content string) (int, bool) {
		skip := 0 // champs à passer avant la commande, dans un fichier au format crontab
		switch {
		case path == "/etc/crontab" || strings.HasPrefix(path, "/etc/cron.d/"):
			skip = 6 // 5 champs horaires et l'utilisateur
		case strings.HasPrefix(path, "/var/spool/cron/crontabs/"):
			skip = 5
		}
		for i, l := range strings.Split(content, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			cmd := l
			if skip > 0 {
				if cronEnv.MatchString(l) {
					continue
				}
				n := skip
				if strings.HasPrefix(l, "@") { // @reboot, @daily… : un seul champ horaire
					n = skip - 4
				}
				f := strings.Fields(l)
				if len(f) <= n {
					continue
				}
				cmd = strings.Join(f[n:], " ")
			}
			if suspiciousCommand(cmd) {
				return i + 1, true
			}
		}
		return 0, false
	})
}}

// CheckSystemd suit les unités .service et .timer de /etc/systemd/system, et les fichiers
// d'environnement posés à côté (k3s.service.env) : un LD_PRELOAD y change ce que charge un
// service root sans toucher à son unité.
var CheckSystemd = Check{ID: checkSystemd, Removal: true, Scope: scopeUnitEnv, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	names, err := listDir(ctx, e, "/etc/systemd/system")
	if err != nil {
		return nil, err
	}
	var paths, envs []string
	for _, n := range names {
		switch {
		case strings.HasSuffix(n, ".service") || strings.HasSuffix(n, ".timer"):
			paths = append(paths, "/etc/systemd/system/"+n)
		case strings.HasSuffix(n, ".env"):
			envs = append(envs, "/etc/systemd/system/"+n)
		}
	}
	units, err := contentChecks(ctx, e, checkSystemd, "unit:", "unitexec:", "Unité systemd : ", paths, unitRunsHidden)
	if err != nil {
		return nil, err
	}
	env, err := contentChecks(ctx, e, checkSystemd, "unit:", "unitexec:", "Environnement d'une unité : ", envs, func(string, string) (int, bool) { return 0, false })
	for i := range env {
		env[i].Since = scopeUnitEnv
	}
	return append(units, env...), err
}}

// scopeUnitEnv : le périmètre où systemd et demarrage se sont mis à suivre les fichiers
// d'environnement des unités (k3s.service.env, /etc/default/k3s).
const scopeUnitEnv = 1

// unitRunsHidden : une ligne ExecStart* qui lance un fichier temporaire ou caché.
func unitRunsHidden(_, content string) (int, bool) {
	for i, l := range strings.Split(content, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "ExecStart") {
			continue
		}
		if _, v, ok := strings.Cut(l, "="); ok && suspiciousCommand(strings.TrimLeft(v, "@-:+!")) {
			return i + 1, true
		}
	}
	return 0, false
}

// contentChecks lit chaque fichier (petit, contenu nécessaire pour les règles) : une observation
// d'état par fichier, plus une règle si bad() reconnaît une ligne suspecte. Le détail donne le
// numéro de ligne, jamais la commande (elle peut contenir un secret).
func contentChecks(ctx context.Context, e *Env, check, statePrefix, rulePrefix, title string, paths []string, bad func(path, content string) (int, bool)) ([]Observation, error) {
	var out []Observation
	for _, p := range paths {
		data, fp, ok, err := readHashed(ctx, e, p)
		if unreadableEntry(err) {
			out = append(out, unreadableObs(check, p, err))
			continue
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		short := p[strings.LastIndex(p, "/")+1:]
		stateKey, ruleKey := statePrefix+p, rulePrefix+p
		if check == checkSystemd {
			stateKey, ruleKey = statePrefix+short, rulePrefix+short
		}
		expected, reason, pkg := e.origin(ctx, p, fp, data)
		sev := SevMedium
		if pkg == "" {
			// Hors paquet, même reconnu à son contenu (qui se forge) : ce qu'un intrus pose
			// pour revenir.
			sev = SevHigh
		}
		out = append(out, Observation{
			Check: check, Key: stateKey, Kind: KindState, Severity: sev, Title: title + p,
			Fingerprint: fp, Path: p, Size: int64(len(data)), Expected: expected, Reason: reason, Package: pkg,
		})
		if line, hit := bad(p, string(data)); hit {
			out = append(out, Observation{
				Check: check, Key: ruleKey, Kind: KindRule, Severity: SevHigh,
				Title:       title + p + " lance un fichier temporaire ou caché",
				Fingerprint: fp, // acceptée, elle se rouvre si le fichier change
				Detail:      fmt.Sprintf("ligne %d de %s (dossier /tmp, /var/tmp, /dev/shm ou caché)", line, p), Path: p,
			})
		}
	}
	return out, nil
}
