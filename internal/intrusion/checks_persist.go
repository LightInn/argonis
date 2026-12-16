package intrusion

import (
	"context"
	"fmt"
	"strings"
)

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
	return contentChecks(ctx, e, "cron", "cron:", "cronexec:", "Tâche planifiée : ", paths, func(content string) (int, bool) {
		for i, l := range strings.Split(content, "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") && suspiciousExecPath(l) {
				return i + 1, true
			}
		}
		return 0, false
	})
}}

// CheckSystemd suit les unités .service et .timer de /etc/systemd/system.
var CheckSystemd = Check{ID: "systemd", Removal: true, Run: func(ctx context.Context, e *Env) ([]Observation, error) {
	names, err := listDir(ctx, e, "/etc/systemd/system")
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, n := range names {
		if strings.HasSuffix(n, ".service") || strings.HasSuffix(n, ".timer") {
			paths = append(paths, "/etc/systemd/system/"+n)
		}
	}
	return contentChecks(ctx, e, "systemd", "unit:", "unitexec:", "Unité systemd : ", paths, func(content string) (int, bool) {
		for i, l := range strings.Split(content, "\n") {
			l = strings.TrimSpace(l)
			if !strings.HasPrefix(l, "ExecStart") {
				continue
			}
			if _, v, ok := strings.Cut(l, "="); ok && suspiciousExecPath(strings.TrimLeft(v, "@-:+!")) {
				return i + 1, true
			}
		}
		return 0, false
	})
}}

// contentChecks lit chaque fichier (petit, contenu nécessaire pour les règles) : une observation
// d'état par fichier, plus une règle si bad() reconnaît une ligne suspecte. Le détail donne le
// numéro de ligne, jamais la commande (elle peut contenir un secret).
func contentChecks(ctx context.Context, e *Env, check, statePrefix, rulePrefix, title string, paths []string, bad func(string) (int, bool)) ([]Observation, error) {
	var out []Observation
	for _, p := range paths {
		data, fp, ok, err := readHashed(ctx, e, p)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		short := p[strings.LastIndex(p, "/")+1:]
		stateKey, ruleKey := statePrefix+p, rulePrefix+p
		if check == "systemd" {
			stateKey, ruleKey = statePrefix+short, rulePrefix+short
		}
		out = append(out, Observation{Check: check, Key: stateKey, Kind: KindState, Severity: SevMedium, Title: title + p,
			Fingerprint: fp, Path: p, Size: int64(len(data))})
		if line, hit := bad(string(data)); hit {
			out = append(out, Observation{Check: check, Key: ruleKey, Kind: KindRule, Severity: SevHigh,
				Title:  title + p + " lance un fichier temporaire ou caché",
				Detail: fmt.Sprintf("ligne %d de %s (dossier /tmp, /var/tmp, /dev/shm ou caché)", line, p), Path: p})
		}
	}
	return out, nil
}
