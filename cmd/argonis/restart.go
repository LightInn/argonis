package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/update"
)

// unitDir est le dossier des unités systemd installées par argonis setup.
var unitDir = "/etc/systemd/system"

// machineUnits liste les services Argonis installés sur cette machine, dans l'ordre de
// redémarrage : le collecteur avant le dashboard (il prépare la base), ou le secondaire.
func machineUnits() []string {
	var out []string
	for _, u := range []string{"argonis-collector.service", "argonis-web.service", "argonis-secondary.service"} {
		if _, err := os.Stat(filepath.Join(unitDir, u)); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// staleUnits renvoie, parmi units, les services actifs qui tournent encore sur un binaire
// remplacé depuis leur démarrage (mise à jour sans redémarrage réussi).
func staleUnits(ctx context.Context, units []string) []string {
	var out []string
	for _, u := range units {
		b, err := exec.CommandContext(ctx, "systemctl", "show", "--property=MainPID", "--value", u).Output() //nolint:gosec // G204 : systemctl en dur, unité tirée de la liste fixe des services Argonis
		pid := strings.TrimSpace(string(b))
		if err != nil || pid == "" || pid == "0" {
			continue
		}
		if update.Stale(pid) {
			out = append(out, u)
		}
	}
	return out
}

// restartUnits redémarre les services donnés, dans l'ordre.
func restartUnits(ctx context.Context, units []string) error {
	for i, u := range units {
		if i > 0 && units[i-1] == "argonis-collector.service" {
			time.Sleep(time.Second) // le collecteur rouvre la base avant le dashboard
		}
		out, err := exec.CommandContext(ctx, "systemctl", "restart", u).CombinedOutput() //nolint:gosec // G204 : systemctl en dur, unité tirée de la liste fixe des services Argonis
		if err != nil {
			return fmt.Errorf("redémarrage de %s : %w %s (journalctl -u %s)", u, err, strings.TrimSpace(string(out)), strings.TrimSuffix(u, ".service"))
		}
		fmt.Printf("  ✓ %s redémarré\n", u)
	}
	return nil
}

// runRestart redémarre les services Argonis de cette machine.
func runRestart(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("à lancer en root : sudo argonis restart")
	}
	units := machineUnits()
	if len(units) == 0 {
		return errors.New("aucun service Argonis installé sur cette machine : lancez sudo argonis setup")
	}
	// Une unité réécrite par une mise à jour doit être relue avant le redémarrage.
	if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload : %w %s", err, strings.TrimSpace(string(out)))
	}
	return restartUnits(ctx, units)
}

// startRestart lance `argonis restart` dans une unité systemd temporaire : le collecteur
// qui reçoit la demande du dashboard est lui-même redémarré et ne doit pas emporter le
// processus qui mène le redémarrage.
func startRestart(ctx context.Context) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(strings.TrimSuffix(exe, " (deleted)")); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, "systemd-run", "--collect", "--quiet", "--unit=argonis-restart", //nolint:gosec // G204 : systemd-run en dur, exe est ce binaire-ci
		"--description=Redémarrage d'Argonis", exe, "restart").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
