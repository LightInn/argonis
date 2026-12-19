package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// podsClient ouvre un client sur un faux serveur d'API qui ne sert que /api/v1/pods.
func podsClient(t *testing.T, h http.HandlerFunc, timeout time.Duration) *Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", h)
	mux.HandleFunc("/api/v1/services", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	hc := srv.Client()
	hc.Timeout = timeout
	return &Client{base: srv.URL, token: func() string { return "" }, http: hc, pulls: map[string]pull{}}
}

func emptyPods(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
}

func TestContainersPagesBy100(t *testing.T) {
	var limit atomic.Value
	c := podsClient(t, func(w http.ResponseWriter, r *http.Request) {
		limit.Store(r.URL.Query().Get("limit"))
		emptyPods(w, r)
	}, 5*time.Second)
	if _, err := c.Containers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := limit.Load(); got != "100" {
		t.Fatalf("limit = %v, attendu 100", got)
	}
}

func TestContainersRetriesOnceOnTimeout(t *testing.T) {
	var calls atomic.Int32
	c := podsClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			time.Sleep(300 * time.Millisecond) // dépasse le délai du client (100 ms)
		}
		emptyPods(w, r)
	}, 100*time.Millisecond)
	if _, err := c.Containers(context.Background()); err != nil {
		t.Fatalf("le second essai devait réussir : %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("%d appels, attendu 2", calls.Load())
	}
}

func TestContainersNoRetryOnForbidden(t *testing.T) {
	var calls atomic.Int32
	c := podsClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "interdit", http.StatusForbidden)
	}, 5*time.Second)
	if _, err := c.Containers(context.Background()); err == nil {
		t.Fatal("erreur attendue")
	}
	if calls.Load() != 1 {
		t.Fatalf("%d appels sur un 403, attendu 1", calls.Load())
	}
}

func TestContainersTimeoutMessage(t *testing.T) {
	var calls atomic.Int32
	c := podsClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(300 * time.Millisecond)
		emptyPods(w, r)
	}, 100*time.Millisecond)
	_, err := c.Containers(context.Background())
	if err == nil {
		t.Fatal("erreur attendue")
	}
	if !strings.Contains(err.Error(), "ne répond pas dans le délai") || strings.Contains(err.Error(), "Client.Timeout") {
		t.Fatalf("message à rendre lisible : %q", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("%d appels, attendu 2 (un seul réessai)", calls.Load())
	}
}
