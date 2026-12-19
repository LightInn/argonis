package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// Une base de la v0.1 (une seule machine) doit s'ouvrir et repartir d'un inventaire vide.
func TestMigrateFromV01(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE scan_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, requested_at TEXT NOT NULL)`,
		`CREATE TABLE targets (id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, image TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL, state TEXT NOT NULL DEFAULT '', public_ports TEXT NOT NULL DEFAULT '',
			coolify_uuid TEXT NOT NULL DEFAULT '', coolify_name TEXT NOT NULL DEFAULT '', coolify_kind TEXT NOT NULL DEFAULT '',
			coolify_project TEXT NOT NULL DEFAULT '', coolify_fqdn TEXT NOT NULL DEFAULT '', coolify_git TEXT NOT NULL DEFAULT '',
			platform INTEGER NOT NULL DEFAULT 0, present INTEGER NOT NULL DEFAULT 1, last_seen TEXT NOT NULL)`,
		`INSERT INTO targets(id, kind, name, source, last_seen) VALUES ('host', 'host', 'srv', 'host', '2026-12-01T00:00:00Z')`,
		`INSERT INTO scan_requests(requested_at) VALUES ('2026-12-01T00:00:00Z')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	st, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	ov, err := st.Overview(ctx)
	if err != nil || len(ov.Targets) != 0 {
		t.Fatalf("après migration: %+v %v", ov.Targets, err)
	}
	if kind, err := st.TakeScanRequests(ctx); err != nil || kind != "full" {
		t.Fatalf("demande existante: %q %v", kind, err)
	}
	// Réouverture : la migration ne se rejoue pas.
	if err := st.SyncTargets(ctx, "srv", []Target{{ID: "srv/host", Kind: "host", Name: "srv", Source: "host:srv"}}, ""); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	st2, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	ov, _ = st2.Overview(ctx)
	if len(ov.Targets) != 1 {
		t.Fatal("la migration ne doit s'appliquer qu'une fois")
	}
}

func TestSilent(t *testing.T) {
	now := time.Now()
	n := Node{Interval: time.Hour, LastSeen: now.Add(-2 * time.Hour)}
	if n.Silent(now) {
		t.Error("2 h pour un intervalle d'1 h : pas encore silencieuse")
	}
	n.LastSeen = now.Add(-4 * time.Hour)
	if !n.Silent(now) {
		t.Error("4 h : silencieuse")
	}
	n.Revoked = true
	if n.Silent(now) {
		t.Error("une machine révoquée n'est pas signalée")
	}
}
