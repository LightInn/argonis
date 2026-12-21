package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// folderReaderClient ouvre, sans cérémonie, une session par une passkey de lecture limitée au
// dossier folder.
func folderReaderClient(t *testing.T, srv *Server, st *store.Store, folder string) *client {
	t.Helper()
	p, err := st.AddPasskey(t.Context(), store.Passkey{CredID: "cred-dossier-" + folder, Name: "client " + folder, RPID: "localhost", Credential: []byte("{}"), Role: store.RoleReader, Folder: folder}, "")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := st.CreateWebSession(t.Context(), store.SessionPasskey, p.ID, "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	srv.forgetPasskeys()
	c := newClient(t, srv.Handler())
	c.cookies[sessionCookie] = &http.Cookie{Name: sessionCookie, Value: tok}
	return c
}

// Ce que le lecteur du dossier client-a ne doit jamais voir : la machine et la cible du
// dossier client-b.
var otherFolder = []string{"srv-secret", "secret-app", "Appli secrète", "client-b"}

// twoFolders : le parc de seed (vps1, dossier client-a) et une machine d'un autre client,
// srv-secret, avec sa propre faille (dossier client-b).
func twoFolders(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st := seed(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:sha256:secret", []store.Pkg{{Ecosystem: "npm", Name: "minimist", Version: "1.2.0"}}, ""))
	must(st.SyncTargets(ctx, "srv-secret", []store.Target{{
		ID: "srv-secret/container:secret", Kind: "container", Name: "secret-app-1", Image: "secret-app:latest",
		Source: "image:sha256:secret", State: "running", CoolifyUUID: "sec456", CoolifyName: "Appli secrète", CoolifyProject: "Client B", CoolifyGit: "b/app main abc1234",
	}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-zzzz-yyyy-xxxx", Summary: "Prototype pollution", Severity: "CRITICAL", Score: 9.8, CVEs: []string{"CVE-2026-2222"}}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "minimist", Version: "1.2.0"}, []store.PkgVuln{{VulnID: "GHSA-zzzz-yyyy-xxxx", Fixed: "1.2.6"}}))
	// La même faille sur les deux : sa fiche ne doit nommer que la cible du dossier.
	must(st.ReplacePackages(ctx, "image:sha256:secret", []store.Pkg{{Ecosystem: "npm", Name: "minimist", Version: "1.2.0"}, {Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}}, ""))
	must(st.SetFleetRules(ctx, "client-a=node:vps1\nclient-b=node:srv-secret", ""))
	// Ce que la flotte sait de srv-secret en dehors de ses constats : machine silencieuse (un
	// secondaire jamais venu), signal d'intrusion critique, analyse en échec, journal des
	// correctifs, pré-annonce qui cite son image.
	must(st.TouchNode(ctx, "vps1", store.RolePrimary, "test", time.Hour, ""))
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	must(err)
	must(st.JoinNode(ctx, secret, "srv-secret", "cle", "v0.18.0"))
	_, err = st.RecordIntrusion(ctx, "srv-secret", map[string]bool{"comptes": true}, []store.IntrusionObs{{
		Check: "comptes", Key: "root2", Kind: "rule", Severity: "critique", Title: "Second compte root sur srv-secret", Fingerprint: "x",
	}}, time.Now())
	must(err)
	id, err := st.StartScan(ctx, "full")
	must(err)
	must(st.FinishScan(ctx, id, "error", "srv-secret : délai dépassé"))
	now := time.Now()
	must(st.AppendPatchLog(ctx, now, []store.PatchEvent{{At: now, Kind: "vuln", Subject: "Appli secrète", Summary: "1 faille devient corrigeable : minimist → 1.2.6"}}))
	for range 2 { // la première lecture d'un flux est muette
		_, err = st.SaveAnnouncements(ctx, "test", []store.Announcement{{ID: strconv.FormatInt(time.Now().UnixNano(), 10), Title: "secret-app 2.0 corrige une faille", Matches: []string{"secret-app"}}})
		must(err)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	return srv, st
}

// TestFolderReaderSeesOnlyItsFolder parcourt toutes les routes enregistrées, GET et POST, avec
// une session limitée au dossier client-a : aucune réponse ne nomme la machine ou la cible du
// dossier client-b, même quand l'adresse demande ce dossier (?dossier=client-b), cite ses
// identifiants ou ceux de ses gestes. Toute route hors de folderReaderRoutes est refusée : une
// route ajoutée sans être relue l'est d'office (plan du tour 7, correction 6).
func TestFolderReaderSeesOnlyItsFolder(t *testing.T) {
	srv, st := twoFolders(t)
	ctx := context.Background()
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"x", "vps1/container:app123", "srv-secret/container:secret", "GHSA-zzzz-yyyy-xxxx", "GHSA-aaaa-bbbb-cccc", "CVE-2026-2222"}
	for _, a := range plan.Actions {
		ids = append(ids, a.ID)
	}
	if !slicesContainsAny(plan.Actions, "srv-secret") {
		t.Fatal("le parc de test doit porter un geste sur srv-secret")
	}
	// Sans limite, l'autre dossier se voit bien : le parcours ci-dessous prouve quelque chose.
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	for _, p := range []string{"/", "/failles", "/targets/" + url.PathEscape("srv-secret/container:secret")} {
		if body := adminC.do(http.MethodGet, p, nil, map[string]string{"Accept": "text/html"}).Body.String(); !strings.Contains(body, "srv-secret") && !strings.Contains(body, "Appli secrète") {
			t.Fatalf("%s : l'administrateur ne voit pas srv-secret", p)
		}
	}
	c := folderReaderClient(t, srv, st, "client-a")
	if rec := c.do(http.MethodGet, "/", nil, map[string]string{"Accept": "text/html"}); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Mon &lt;blog&gt;") {
		t.Fatalf("le lecteur voit son dossier : %d", rec.Code)
	}
	seen := map[string]bool{}
	for _, rt := range srv.routes() {
		seen[rt.pattern] = true
		if rt.pattern == "POST /deconnexion" {
			continue
		}
		method, _ := concrete(rt.pattern)
		for _, id := range ids {
			path := withParams(rt.pattern, id)
			for _, q := range []string{"", "?dossier=client-b", "?" + url.Values{"id": {id}, "action": {id}, "q": {"secret"}, "dossier": {"-"}, "etiquette": {""}}.Encode()} {
				rec := c.do(method, path+q, nil, map[string]string{"Accept": "text/html", "HX-Request": "true"})
				body := withoutEcho(rec.Body.String(), id)
				if !folderReaderRoutes[rt.pattern] && (rec.Code != http.StatusForbidden || !strings.Contains(body, "Accès limité à un dossier")) {
					t.Errorf("%s %s : %d, refus attendu", method, path+q, rec.Code)
				}
				for _, s := range otherFolder {
					if strings.Contains(body, s) || strings.Contains(body, url.PathEscape(s)) {
						t.Errorf("%s %s : la réponse (%d) nomme %q, d'un autre dossier", method, path+q, rec.Code, s)
					}
				}
			}
		}
	}
	for p := range folderReaderRoutes {
		if !seen[p] {
			t.Errorf("folderReaderRoutes : %s n'est pas une route", p)
		}
		if !readerRoutes[p] {
			t.Errorf("%s : ouverte au dossier mais pas en lecture", p)
		}
	}
	// Le cookie d'un filtre posé avant ne l'élargit pas non plus.
	c.cookies[cookieFolder] = &http.Cookie{Name: cookieFolder, Value: "client-b"}
	if body := c.do(http.MethodGet, "/failles", nil, nil).Body.String(); strings.Contains(body, "srv-secret") || !strings.Contains(body, "Mon &lt;blog&gt;") {
		t.Error("cookie du dossier client-b : le lecteur reste sur client-a")
	}
}

// withoutEcho retire de la réponse ce que la requête y a mis elle-même (l'identifiant demandé,
// repris dans un lien ou un champ caché), sous toutes ses écritures : seul compte ce que le
// serveur a tiré de la base.
func withoutEcho(body, id string) string {
	for _, e := range []string{url.QueryEscape(id), url.PathEscape(id), html.EscapeString(id), id} {
		body = strings.ReplaceAll(body, e, "")
	}
	return body
}

// withParams : l'adresse d'un motif, chaque paramètre remplacé par id.
func withParams(pattern, id string) string {
	_, path, _ := strings.Cut(pattern, " ")
	path = strings.ReplaceAll(path, "{$}", "")
	for _, p := range []string{"{id}", "{name}", "{kind}", "{action}"} {
		path = strings.ReplaceAll(path, p, url.PathEscape(id))
	}
	return path
}

func slicesContainsAny(as []store.Action, node string) bool {
	for _, a := range as {
		for _, t := range a.Targets {
			if strings.HasPrefix(t.ID, node+"/") {
				return true
			}
		}
	}
	return false
}

// L'invitation en lecture se limite à un dossier connu ; la page Accès dit ce que voit chaque
// passkey, et la session du lecteur garde son dossier.
func TestInviteForFolder(t *testing.T) {
	srv, st := twoFolders(t)
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	body := adminC.do(http.MethodGet, "/passkeys", nil, nil).Body.String()
	if !strings.Contains(body, `<option value="client-a">le dossier client-a (1 cible)</option>`) {
		t.Fatalf("choix du dossier absent : %s", body)
	}
	if body := adminC.do(http.MethodPost, "/passkeys/lecture?dossier=inconnu", nil, nil).Body.String(); !strings.Contains(body, "Dossier inconnu") {
		t.Errorf("dossier inconnu accepté : %s", body)
	}
	body = adminC.do(http.MethodPost, "/passkeys/lecture?dossier=client-a", nil, nil).Body.String()
	_, rest, _ := strings.Cut(body, `class="invite-code">`)
	code, _, _ := strings.Cut(rest, "<")
	role, folder, ok, err := st.PasskeyCodeScope(t.Context(), code)
	if err != nil || !ok || role != store.RoleReader || folder != "client-a" || !strings.Contains(body, "limité au dossier <b>client-a</b>") {
		t.Fatalf("code %q : %q %q %v %v", code, role, folder, ok, err)
	}
	if _, _, err := st.CreatePasskeyCodeScoped(t.Context(), store.PasskeyCodeTTL, store.RoleAdmin, "client-a"); err == nil {
		t.Error("un code d'administration limité à un dossier a été créé")
	}
	folderReaderClient(t, srv, st, "client-a")
	body = adminC.do(http.MethodGet, "/passkeys", nil, nil).Body.String()
	if !strings.Contains(body, "voit le dossier <b>client-a</b>, rien d'autre") || !strings.Contains(body, "voit et règle tout le parc") || !strings.Contains(body, "dossier client-a</span>") {
		t.Errorf("la page Accès ne dit pas ce que voit chaque passkey : %s", body)
	}
}
