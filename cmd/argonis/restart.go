package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/update"
	"github.com/LightInn/argonis/internal/web"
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

// systemctl lance systemctl et renvoie sa sortie ; remplacé dans les tests.
var systemctl = func(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput() //nolint:gosec // G204 : systemctl en dur, arguments tirés de la liste fixe des services Argonis
	return strings.TrimSpace(string(out)), err
}

const (
	collectorUnit = "argonis-collector.service"
	webUnit       = "argonis-web.service"
)

// settleWindow : durée pendant laquelle un service doit rester en marche, sans redémarrage,
// pour être dit reparti. Seul un dashboard qui s'arrête ou boucle (port pris, panne, version
// antérieure qui sortait faute de base) fait arrêter le collecteur par settle.
//
// Le dashboard écoute avant d'ouvrir sa base (runServe) : en marche ne suffit pas, il doit
// aussi l'avoir ouverte (webReady). Une base tenue par le collecteur (mise à niveau) s'attend
// jusqu'à webOpenWait, sans arrêter le collecteur ; une base qui ne s'ouvre pas pour une autre
// raison (droits, dossier) est un échec, avec sa cause.
var settleWindow, settlePoll, webOpenWait = 15 * time.Second, time.Second, 3 * time.Minute

// restartUnits redémarre les services donnés, dans l'ordre, puis vérifie qu'ils sont repartis.
func restartUnits(ctx context.Context, units []string) error {
	prev := ""
	for _, u := range units {
		if prev == collectorUnit {
			time.Sleep(settlePoll) // le collecteur rouvre la base avant le dashboard
		}
		prev = u
		if out, err := systemctl(ctx, "restart", u); err != nil {
			return fmt.Errorf("redémarrage de %s : %w %s (journalctl -u %s)", u, err, out, strings.TrimSuffix(u, ".service"))
		}
		fmt.Printf("  ✓ %s redémarré\n", u)
	}
	return settle(ctx, units)
}

// settle vérifie que chaque service tient. Le dashboard qui ne repart pas (le collecteur,
// relancé juste avant, occupe la base) est relancé seul, collecteur à l'arrêt, puis le
// collecteur reprend : personne n'a à le faire à la main.
func settle(ctx context.Context, units []string) error {
	var failed []string
	for _, u := range units {
		ok, err := settleUnit(ctx, u)
		if err != nil {
			return err
		}
		if !ok {
			failed = append(failed, u)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%s ne tient pas après son redémarrage (journalctl -u %s -n 30)",
			strings.Join(failed, ", "), strings.TrimSuffix(failed[0], ".service"))
	}
	return nil
}

// settleUnit vérifie qu'un service tient ; pour le dashboard, qu'il a aussi ouvert sa base
// (webReady), après une relance dans l'ordre s'il ne tenait pas (healWeb).
func settleUnit(ctx context.Context, u string) (bool, error) {
	if u != webUnit {
		return stable(ctx, u), nil
	}
	ok, healed := stable(ctx, u), false
	// Le collecteur compte même s'il n'était pas à redémarrer cette fois (dashboard seul
	// resté sur l'ancien binaire) : c'est lui qui occupe la base.
	if !ok && slices.Contains(machineUnits(), collectorUnit) {
		var err error
		if ok, err = healWeb(ctx); err != nil {
			return false, err
		}
		healed = ok
	}
	if !ok {
		return false, nil
	}
	if err := webReady(ctx); err != nil {
		return false, err
	}
	if healed {
		fmt.Printf("  ✓ %s reparti\n", u)
	}
	return true, nil
}

// healWeb relance le dashboard collecteur à l'arrêt, puis relance le collecteur ; ok : le
// dashboard tient.
func healWeb(ctx context.Context) (ok bool, err error) {
	fmt.Printf("  … %s ne repart pas pendant que le collecteur écrit : relance dans l'ordre\n", webUnit)
	_, _ = systemctl(ctx, "stop", collectorUnit)
	_, _ = systemctl(ctx, "restart", webUnit)
	ok = stable(ctx, webUnit)
	// Le collecteur repart quoi qu'il arrive, même si la commande est interrompue (Ctrl-C,
	// arrêt de l'unité de redémarrage) : sinon plus d'analyse ni d'alerte.
	startCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if out, err := systemctl(startCtx, "start", collectorUnit); err != nil {
		return false, fmt.Errorf("relance de %s : %w %s", collectorUnit, err, out)
	}
	return ok, nil
}

// webReady attend que le dashboard ait ouvert sa base, d'après son /healthz.
func webReady(ctx context.Context) error {
	deadline := time.Now().Add(webOpenWait)
	said := false
	for {
		state, cause, err := webHealth(ctx)
		switch {
		case err == nil && state == "":
			return nil // base ouverte
		case err == nil && state == web.StateFailed:
			return fmt.Errorf("%s est en marche mais n'ouvre pas sa base : %s (journalctl -u argonis-web -n 30)", webUnit, cause)
		case err == nil && cause != "" && !said:
			fmt.Printf("  … %s attend la base : %s\n", webUnit, cause)
			said = true
		}
		if time.Now().After(deadline) {
			if err != nil {
				return fmt.Errorf("%s ne répond pas sur /healthz : %w (journalctl -u argonis-web -n 30)", webUnit, err)
			}
			return fmt.Errorf("%s attend toujours la base après %s : %s (journalctl -u argonis-web -n 30)",
				webUnit, webOpenWait, cmpOr(cause, "ouverture en cours"))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(settlePoll):
		}
	}
}

// webHealth lit l'état du dashboard sur son /healthz (adresse de web.env) : state est vide
// une fois la base ouverte (web.StateOpening, web.StateFailed sinon). Remplacé dans les tests.
var webHealth = func(ctx context.Context) (state, cause string, err error) {
	loadEnvFile(envMain)
	loadEnvFile(envWeb)
	cfg, err := config.FromEnv()
	if err != nil {
		return "", "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+localAddr(cfg.Listen)+"/healthz", http.NoBody)
	if err != nil {
		return "", "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("code %d", resp.StatusCode)
	}
	return resp.Header.Get("X-Argonis-State"), resp.Header.Get("X-Argonis-Cause"), nil
}

// stable dit si le service reste en marche, sous le même processus, pendant settleWindow.
func stable(ctx context.Context, unit string) bool {
	first := ""
	for waited := time.Duration(0); ; waited += settlePoll {
		state, _ := systemctl(ctx, "show", "--property=ActiveState,MainPID,NRestarts", unit)
		lines := strings.Split(state, "\n")
		if !slices.Contains(lines, "ActiveState=active") || slices.Contains(lines, "MainPID=0") {
			return false // arrêté, en échec ou entre deux relances
		}
		if first == "" {
			first = state
		}
		if state != first {
			return false // relancé entre-temps : il boucle
		}
		if waited >= settleWindow {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(settlePoll):
		}
	}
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
