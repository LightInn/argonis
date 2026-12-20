package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func TestPasskeyCodeSingleUse(t *testing.T) {
	ctx := t.Context()
	st := storetest.Open(t)
	code, exp, err := st.CreatePasskeyCode(ctx, store.PasskeyCodeTTL)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 19 || strings.Count(code, "-") != 3 || time.Until(exp) < 14*time.Minute {
		t.Fatalf("code %q, expiration %s", code, exp)
	}
	// Retapé en minuscules et sans tirets, le code vaut toujours.
	loose := strings.ToLower(strings.ReplaceAll(code, "-", ""))
	if ok, err := st.PasskeyCodeValid(ctx, loose); err != nil || !ok {
		t.Fatalf("code valide refusé : %v %v", ok, err)
	}
	p, err := st.AddPasskey(ctx, store.Passkey{CredID: "c1", Name: "clé", RPID: "localhost", Credential: []byte("{}")}, loose)
	if err != nil || p.ID == "" {
		t.Fatalf("ajout : %v %+v", err, p)
	}
	if _, err := st.AddPasskey(ctx, store.Passkey{CredID: "c2", Name: "autre", RPID: "localhost", Credential: []byte("{}")}, code); !errors.Is(err, store.ErrBadPasskeyCode) {
		t.Fatalf("un code sert une seule fois : %v", err)
	}
	if _, err := st.AddPasskey(ctx, store.Passkey{CredID: "c3"}, "AAAA-BBBB-CCCC-DDDD"); !errors.Is(err, store.ErrBadPasskeyCode) {
		t.Fatalf("code inventé accepté : %v", err)
	}
	expired, _, err := st.CreatePasskeyCode(ctx, -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.PasskeyCodeValid(ctx, expired); ok {
		t.Fatal("code expiré accepté")
	}
	if _, err := st.AddPasskey(ctx, store.Passkey{CredID: "c4"}, expired); !errors.Is(err, store.ErrBadPasskeyCode) {
		t.Fatalf("code expiré consommé : %v", err)
	}
	if has, _ := st.HasPasskeys(ctx); !has {
		t.Fatal("passkey absente")
	}
}

func TestWebSessions(t *testing.T) {
	ctx := t.Context()
	st := storetest.Open(t)
	p, err := st.AddPasskey(ctx, store.Passkey{CredID: "c1", Name: "clé", RPID: "localhost", Credential: []byte("{}")}, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateWebSession(ctx, store.SessionPasskey, p.ID, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := st.WebSessionOf(ctx, tok)
	if err != nil || ws.PasskeyID != p.ID || ws.Method != store.SessionPasskey {
		t.Fatalf("session : %+v %v", ws, err)
	}
	if _, err := st.WebSessionOf(ctx, tok+"x"); !errors.Is(err, store.ErrBadSession) {
		t.Fatalf("jeton inconnu : %v", err)
	}

	// Expiration.
	if err := st.ExpireWebSession(ctx, tok, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WebSessionOf(ctx, tok); !errors.Is(err, store.ErrBadSession) {
		t.Fatalf("session expirée acceptée : %v", err)
	}

	// Déconnexion.
	tok2, _, _ := st.CreateWebSession(ctx, store.SessionPasskey, p.ID, "")
	if err := st.DeleteWebSession(ctx, tok2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WebSessionOf(ctx, tok2); !errors.Is(err, store.ErrBadSession) {
		t.Fatal("session fermée encore valable")
	}

	// Révoquer la passkey ferme ses sessions, pas celles des autres.
	tok3, _, _ := st.CreateWebSession(ctx, store.SessionPasskey, p.ID, "")
	tok4, _, _ := st.CreateWebSession(ctx, store.SessionPassword, "", "")
	if err := st.DeletePasskey(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.WebSessionOf(ctx, tok3); !errors.Is(err, store.ErrBadSession) {
		t.Fatal("session d'une passkey révoquée encore valable")
	}
	if _, err := st.WebSessionOf(ctx, tok4); err != nil {
		t.Fatalf("autre session fermée : %v", err)
	}
	if has, _ := st.HasPasskeys(ctx); has {
		t.Fatal("passkey révoquée encore listée")
	}
}
