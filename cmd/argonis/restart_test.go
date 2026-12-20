package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Le dashboard qui boucle parce que le collecteur occupe la base est relancé collecteur à
// l'arrêt, puis le collecteur reprend : la mise à jour se répare seule.
func TestRestartHealsADashboardThatCannotStart(t *testing.T) {
	oldCtl, oldWin, oldPoll := systemctl, settleWindow, settlePoll
	defer func() { systemctl, settleWindow, settlePoll = oldCtl, oldWin, oldPoll }()
	settleWindow, settlePoll = 3*time.Millisecond, time.Millisecond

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

// Un dashboard qui écoute en attendant la base reste sous le même processus : il est en marche,
// et le collecteur, qui fait sa mise à niveau, n'est pas arrêté pour lui.
func TestRestartLeavesCollectorAloneWhileDashboardWaits(t *testing.T) {
	oldCtl, oldWin, oldPoll := systemctl, settleWindow, settlePoll
	defer func() { systemctl, settleWindow, settlePoll = oldCtl, oldWin, oldPoll }()
	settleWindow, settlePoll = 3*time.Millisecond, time.Millisecond
	var calls []string
	systemctl = func(_ context.Context, args ...string) (string, error) {
		if args[0] == "show" {
			return "MainPID=42\nNRestarts=0\nActiveState=active", nil
		}
		calls = append(calls, args[0]+" "+args[len(args)-1])
		return "", nil
	}
	dir := t.TempDir()
	for _, u := range []string{collectorUnit, webUnit} {
		if err := os.WriteFile(filepath.Join(dir, u), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldDir := unitDir
	unitDir = dir
	defer func() { unitDir = oldDir }()
	if err := restartUnits(context.Background(), []string{collectorUnit, webUnit}); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(calls, ", "), "restart "+collectorUnit+", restart "+webUnit; got != want {
		t.Errorf("appels : %s\nattendu : %s", got, want)
	}
}
