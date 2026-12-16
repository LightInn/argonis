package intrusion

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

func fakeEnv(c *fakeClock) *Env {
	return NewEnv(NewMemReader(nil), nil, NewThrottle(0, 0, c))
}

func TestRunSequentialAndCounts(t *testing.T) {
	var active, peak atomic.Int32
	mk := func(id string) Check {
		return Check{ID: id, Removal: id == "b", Run: func(ctx context.Context, e *Env) ([]Observation, error) {
			n := active.Add(1)
			if n > peak.Load() {
				peak.Store(n)
			}
			defer active.Add(-1)
			return []Observation{{Check: id, Key: "k"}}, nil
		}}
	}
	res := Run(context.Background(), []Check{mk("a"), mk("b"), mk("c")}, fakeEnv(newFake()), time.Hour)
	if peak.Load() != 1 {
		t.Fatalf("contrôles simultanés : %d", peak.Load())
	}
	if fmt.Sprint(res.Ran) != "[a b c]" || len(res.Observations) != 3 || !res.Removal["b"] || res.Removal["a"] {
		t.Fatalf("res = %+v", res)
	}
}

func TestRunUnreadableIsNotClean(t *testing.T) {
	bad := Check{ID: "x", Run: func(context.Context, *Env) ([]Observation, error) {
		return []Observation{{Check: "x", Key: "ignorée"}}, fmt.Errorf("passwd: %w", ErrUnreadable)
	}}
	res := Run(context.Background(), []Check{bad}, fakeEnv(newFake()), time.Hour)
	if len(res.Ran) != 0 || len(res.Observations) != 0 || res.Unreadable["x"] == "" {
		t.Fatalf("res = %+v", res)
	}
}

func TestRunBudgetStopsAndMarksIncomplete(t *testing.T) {
	c := newFake()
	slow := Check{ID: "a", Run: func(ctx context.Context, e *Env) ([]Observation, error) {
		return nil, e.Clock().Sleep(ctx, 11*time.Minute)
	}}
	next := Check{ID: "b", Run: func(context.Context, *Env) ([]Observation, error) {
		t.Fatal("le budget est épuisé : b ne doit pas tourner")
		return nil, nil
	}}
	res := Run(context.Background(), []Check{slow, next}, fakeEnv(c), 10*time.Minute)
	if !res.Incomplete || fmt.Sprint(res.Skipped) != "[b]" || res.Elapsed < 11*time.Minute {
		t.Fatalf("res = %+v", res)
	}
}

func TestRunRecoversFromPanic(t *testing.T) {
	boom := Check{ID: "p", Run: func(context.Context, *Env) ([]Observation, error) { panic("boum") }}
	ok := Check{ID: "q", Run: func(context.Context, *Env) ([]Observation, error) { return nil, nil }}
	res := Run(context.Background(), []Check{boom, ok}, fakeEnv(newFake()), time.Hour)
	if res.Unreadable["p"] == "" || fmt.Sprint(res.Ran) != "[q]" {
		t.Fatalf("res = %+v", res)
	}
}

func TestRunCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch := Check{ID: "a", Run: func(context.Context, *Env) ([]Observation, error) {
		t.Fatal("ne doit pas tourner")
		return nil, errors.New("x")
	}}
	res := Run(ctx, []Check{ch}, fakeEnv(newFake()), time.Hour)
	if fmt.Sprint(res.Skipped) != "[a]" || !res.Incomplete {
		t.Fatalf("res = %+v", res)
	}
}
