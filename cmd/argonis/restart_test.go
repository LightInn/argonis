package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/web"
)

// Le dashboard qui boucle parce que le collecteur occupe la base est relancé collecteur à
// l'arrêt, puis le collecteur reprend : la mise à jour se répare seule.
func TestRestartHealsADashboardThatCannotStart(t *testing.T) {
	oldCtl, oldWin, oldPoll := systemctl, settleWindow, settlePoll
	defer func() { systemctl, settleWindow, settlePoll = oldCtl, oldWin, oldPoll }()
	settleWindow, settlePoll = 3*time.Millisecond, time.Millisecond
	fakeWebHealth(t, func() (string, string, error) { return "", "", nil })

	collector, webPID := true, 100
	var calls []string
	systemctl = func(_ context.Context, args ...string) (string, error) {
		unit := args[len(args)-1]
		switch args[0] {
		case "stop":
			collector = false
		case "start":
			collector = true
		case "show":
			if unit == webUnit {
				if collector {
					webPID++ // il échoue et repart sans cesse tant que le collecteur écrit
				}
				return "MainPID=" + string(rune('0'+webPID%10)) + "1\nNRestarts=1\nActiveState=active", nil
			}
			return "MainPID=7\nNRestarts=0\nActiveState=active", nil
		}
		calls = append(calls, args[0]+" "+unit)
		return "", nil
	}
	dir := t.TempDir() // les deux services sont installés sur la machine
	for _, u := range []string{collectorUnit, webUnit} {
		if err := os.WriteFile(filepath.Join(dir, u), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldDir := unitDir
	unitDir = dir
	defer func() { unitDir = oldDir }()
	// Le contexte annulé pendant la réparation (Ctrl-C) ne laisse pas le collecteur à l'arrêt.
	ctx, cancel := context.WithCancel(context.Background())
	inner := systemctl
	systemctl = func(c context.Context, args ...string) (string, error) {
		if args[0] == "start" {
			if c.Err() != nil {
				t.Error("le collecteur est relancé avec un contexte annulé")
			}
		}
		out, err := inner(c, args...)
		if args[0] == "stop" {
			defer cancel()
		}
		return out, err
	}
	_ = restartUnits(ctx, []string{collectorUnit, webUnit})
	want := "restart " + collectorUnit + ", restart " + webUnit + ", stop " + collectorUnit + ", restart " + webUnit + ", start " + collectorUnit
	if got := strings.Join(calls, ", "); got != want {
		t.Errorf("ordre : %s\nattendu : %s", got, want)
	}
	if !collector {
		t.Error("le collecteur doit toujours être relancé")
	}
}

func TestRestartSaysWhichServiceDoesNotHold(t *testing.T) {
	oldCtl, oldWin, oldPoll := systemctl, settleWindow, settlePoll
	defer func() { systemctl, settleWindow, settlePoll = oldCtl, oldWin, oldPoll }()
	settleWindow, settlePoll = 3*time.Millisecond, time.Millisecond
	fakeWebHealth(t, func() (string, string, error) { return "", "", nil })
	systemctl = func(_ context.Context, args ...string) (string, error) {
		if args[0] == "show" {
			return "MainPID=0\nNRestarts=4\nActiveState=activating", nil
		}
		return "", nil
	}
	err := restartUnits(context.Background(), []string{"argonis-secondary.service"})
	if err == nil || !strings.Contains(err.Error(), "journalctl -u argonis-secondary") {
		t.Errorf("erreur attendue avec le journal à lire : %v", err)
	}
}

// fakeWebHealth remplace la lecture de /healthz du dashboard le temps du test.
func fakeWebHealth(t *testing.T, fn func() (state, cause string, err error)) {
	t.Helper()
	old, oldWait := webHealth, webOpenWait
	t.Cleanup(func() { webHealth, webOpenWait = old, oldWait })
	webHealth = func(context.Context) (string, string, error) { return fn() }
	webOpenWait = 50 * time.Millisecond
}

// twoUnits installe le collecteur et le dashboard dans un dossier d'unités du test.
func twoUnits(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	for _, u := range []string{collectorUnit, webUnit} {
		if err := os.WriteFile(filepath.Join(dir, u), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldDir := unitDir
	unitDir = dir
	t.Cleanup(func() { unitDir = oldDir })
}

// Le dashboard reste sous le même processus pendant qu'il attend la base ; ce que dit son
// /healthz décide. Dans tous les cas, le collecteur n'est pas arrêté pour lui : il n'y est pour
// rien (droits, dossier) ou fait sa mise à niveau.
func TestRestartChecksTheDashboardOpenedItsBase(t *testing.T) {
	const locked = "la base est tenue par une autre écriture (mise à niveau du collecteur ?)"
	for _, tc := range []struct {
		name   string
		health func(n int) (string, string, error)
		want   string // erreur attendue ; vide : reparti
	}{
		{"base ouverte", func(int) (string, string, error) { return "", "", nil }, ""},
		{"verrou du collecteur, puis ouverte", func(n int) (string, string, error) {
			if n < 3 {
				return web.StateOpening, locked, nil
			}
			return "", "", nil
		}, ""},
		{"base inaccessible", func(int) (string, string, error) {
			return web.StateFailed, "accès à la base refusé (droits du fichier ou du dossier)", nil
		}, "n'ouvre pas sa base : accès à la base refusé"},
		{"verrou jamais rendu", func(int) (string, string, error) { return web.StateOpening, locked, nil }, "attend toujours la base"},
		{"healthz muet", func(int) (string, string, error) { return "", "", errors.New("connection refused") }, "ne répond pas sur /healthz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldCtl, oldWin, oldPoll := systemctl, settleWindow, settlePoll
			defer func() { systemctl, settleWindow, settlePoll = oldCtl, oldWin, oldPoll }()
			settleWindow, settlePoll = 3*time.Millisecond, time.Millisecond
			n := 0
			fakeWebHealth(t, func() (string, string, error) { n++; return tc.health(n) })
			twoUnits(t)
			var calls []string
			systemctl = func(_ context.Context, args ...string) (string, error) {
				if args[0] == "show" {
					return "MainPID=42\nNRestarts=0\nActiveState=active", nil
				}
				calls = append(calls, args[0]+" "+args[len(args)-1])
				return "", nil
			}
			err := restartUnits(context.Background(), []string{collectorUnit, webUnit})
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("erreur %v, attendu %q", err, tc.want)
			}
			if got, want := strings.Join(calls, ", "), "restart "+collectorUnit+", restart "+webUnit; got != want {
				t.Errorf("appels : %s\nattendu : %s", got, want)
			}
		})
	}
}
