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

// Un code de lecture donne une passkey de lecture, et les sessions qu'elle ouvre le restent ;
// un code ordinaire ou un ajout par session donne une passkey d'administration.
func TestReaderPasskeyRole(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	code, _, err := st.CreatePasskeyCodeFor(ctx, time.Minute, store.RoleReader)
	if err != nil {
		t.Fatal(err)
	}
	if role, ok, err := st.PasskeyCodeRole(ctx, code); err != nil || !ok || role != store.RoleReader {
		t.Fatalf("code : %q %v %v", role, ok, err)
	}
	reader, err := st.AddPasskey(ctx, store.Passkey{CredID: "r", Name: "collègue", RPID: "localhost", Credential: []byte("{}")}, code)
	if err != nil || !reader.Reader() {
		t.Fatalf("passkey de lecture : %+v %v", reader, err)
	}
	admin, err := st.AddPasskey(ctx, store.Passkey{CredID: "a", Name: "moi", RPID: "localhost", Credential: []byte("{}")}, "")
	if err != nil || admin.Role != store.RoleAdmin {
		t.Fatalf("passkey d'administration : %+v %v", admin, err)
	}
	if _, _, err := st.CreatePasskeyCodeFor(ctx, time.Minute, "root"); err == nil {
		t.Error("niveau inconnu accepté")
	}
	for _, c := range []struct {
		method, id, want string
	}{{store.SessionPasskey, reader.ID, store.RoleReader}, {store.SessionPasskey, admin.ID, store.RoleAdmin}, {store.SessionPassword, "", store.RoleAdmin}} {
		tok, _, err := st.CreateWebSession(ctx, c.method, c.id, "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		ws, err := st.WebSessionOf(ctx, tok)
		if err != nil || ws.Role != c.want {
			t.Errorf("session %s %s : %q %v", c.method, c.id, ws.Role, err)
		}
	}
	// Une session de passkey dont la passkey n'existe plus (suppression qui aurait oublié les
	// sessions, base restaurée en partie) est refusée, jamais promue administrateur.
	tok, _, err := st.CreateWebSession(ctx, store.SessionPasskey, "disparue", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if ws, err := st.WebSessionOf(ctx, tok); !errors.Is(err, store.ErrBadSession) {
		t.Errorf("session de passkey disparue : %q %v", ws.Role, err)
	}
	keys, err := st.Passkeys(ctx)
	if err != nil || len(keys) != 2 {
		t.Fatalf("liste : %+v %v", keys, err)
	}
	for _, k := range keys {
		if k.Reader() != (k.CredID == "r") {
			t.Errorf("liste : %s est %s", k.Name, k.Role)
		}
	}
}

// Le journal des accès regroupe les échecs d'une adresse et ne garde que les dernières lignes.
func TestAccessLog(t *testing.T) {
	st := storetest.Open(t)
	ctx := t.Context()
	for range 5 {
		if err := st.LogAccess(ctx, store.AccessEvent{Kind: store.AccessFailed, Method: "password", Addr: "198.51.100.66"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.LogAccess(ctx, store.AccessEvent{Kind: store.AccessFailed, Method: "code", Addr: "198.51.100.66"}, ""); err != nil {
		t.Fatal(err)
	}
	log, err := st.AccessLog(ctx, 10)
	if err != nil || len(log) != 2 || log[1].Count != 5 || log[1].What() != "échecs par mot de passe" || log[0].What() != "échec avec un code" {
		t.Fatalf("journal : %+v %v", log, err)
	}
	for i := range 600 {
		if err := st.LogAccess(ctx, store.AccessEvent{Kind: store.AccessLogin, Method: "passkey", Addr: "192.0.2.1"}, ""); err != nil {
			t.Fatalf("connexion %d : %v", i, err)
		}
	}
	if log, _ := st.AccessLog(ctx, 1000); len(log) > 501 {
		t.Errorf("%d lignes gardées", len(log))
	}
}
