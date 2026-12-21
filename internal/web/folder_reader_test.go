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
	"github.com/LightInn/argonis/internal/store/storetest"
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

// twoFolders : le parc de seed (vps1, dossier client-a) et une machine d'un autre client,
// srv-secret, avec sa propre faille (dossier client-b), plus ce que la base garde hors des
// constats dans l'autre dossier et hors de tout dossier (storetest.FolderTraces) : ce que le
// lecteur de client-a ne doit jamais voir.
func twoFolders(t *testing.T) (*Server, *store.Store, storetest.Traces) {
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
	secretApp := store.Target{
		ID: "srv-secret/container:secret", Kind: "container", Name: "secret-app-1", Image: "secret-app:latest",
		Source: "image:sha256:secret", State: "running", CoolifyUUID: "sec456", CoolifyName: "Appli secrète", CoolifyProject: "Client B", CoolifyGit: "b/app main abc1234",
	}
	must(st.SyncTargets(ctx, "srv-secret", []store.Target{secretApp}, ""))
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
	tr := storetest.FolderTraces(t, st, secretApp, store.Target{
		ID: "vps1/container:app123", Kind: "container", Name: "app123-1", Image: "blog:latest",
		Source: "image:sha256:blog", State: "running", CoolifyUUID: "app123", CoolifyName: "Mon <blog>", CoolifyProject: "Perso / production", CoolifyGit: "me/blog main abc1234",
	}) // la cible de seed, telle quelle
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	return srv, st, tr
}

// TestFolderReaderSeesOnlyItsFolder parcourt toutes les routes enregistrées, GET et POST, avec
// une session limitée au dossier client-a : aucune réponse ne nomme la machine ou la cible du
// dossier client-b, même quand l'adresse demande ce dossier (?dossier=client-b), cite ses
// identifiants ou ceux de ses gestes. Toute route hors de folderReaderRoutes est refusée : une
// route ajoutée sans être relue l'est d'office (plan du tour 7, correction 6).
func TestFolderReaderSeesOnlyItsFolder(t *testing.T) {
	srv, st, tr := twoFolders(t)
	ctx := context.Background()
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	ids := append([]string{"x", "vps1/container:app123", "srv-secret/container:secret", "GHSA-zzzz-yyyy-xxxx", "GHSA-aaaa-bbbb-cccc", "CVE-2026-2222"}, tr.IDs...)
	for _, a := range plan.Actions {
		ids = append(ids, a.ID)
	}
	if !slicesContainsAny(plan.Actions, "srv-secret") {
		t.Fatal("le parc de test doit porter un geste sur srv-secret")
	}
	// Sans limite, l'autre dossier se voit bien : le parcours ci-dessous prouve quelque chose.
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	for p, want := range map[string]string{
		"/":        "srv-secret",
		"/failles": "srv-libre/container:libre", // « Suivies et disparues » : la décision hors dossier
		"/targets/" + url.PathEscape("srv-secret/container:secret"): "Appli secrète",
		"/vulns/GHSA-gone-gone-gone":                                "srv-libre", // fiche purgée : l'historique
		"/vulns/" + tr.Elsewhere:                                    "Appli secrète",
		"/failles/export?format=csv&all=1":                          "note secrète acceptée", // décision en vigueur de client-b
		"/projets/etat.md?depuis=2000-01-01":                        "sur Appli libre",       // « Corrigé » : la cible hors dossier
		"/projets/etat.md":                                          "note secrète acceptée", // « Décisions »
		"/projets/etat.md?etiquette=":                               "note secrète du geste", // « Sur des gestes entiers »
		"/failles/export?format=json&all=1":                         "note secrète du geste", // action_decision
	} {
		if body := adminC.do(http.MethodGet, p, nil, map[string]string{"Accept": "text/html"}).Body.String(); !strings.Contains(body, want) {
			t.Fatalf("%s : l'administrateur ne voit pas %q\n%s", p, want, body)
		}
	}
	// Le geste de reconstruction partagé : l'administrateur y lit le dépôt et le Dockerfile de
	// client-b, le lecteur de client-a y trouve son image (le parcours ci-dessous vérifie qu'il
	// n'y lit rien d'autre).
	c := folderReaderClient(t, srv, st, "client-a")
	geste := pathGeste + "?" + url.Values{"id": {tr.Shared}, paramPart: {partLater}}.Encode()
	hx := map[string]string{"Accept": "text/html", "HX-Request": "true"}
	if body := adminC.do(http.MethodGet, geste, nil, hx).Body.String(); !strings.Contains(body, "depot-prive") || !strings.Contains(body, "secret-build/Dockerfile") {
		t.Fatalf("%s : l'administrateur ne voit pas la source de l'image de client-b\n%s", geste, body)
	}
	if body := c.do(http.MethodGet, geste, nil, hx).Body.String(); !strings.Contains(body, "clienta/app") {
		t.Fatalf("%s : le lecteur ne voit pas son image\n%s", geste, body)
	}
	// L'administrateur qui filtre un dossier n'y voit pas non plus les décisions des autres
	// (« Suivies et disparues »).
	if body := adminC.do(http.MethodGet, "/failles?dossier=client-a", nil, nil).Body.String(); strings.Contains(body, "srv-libre") || strings.Contains(body, "srv-secret") {
		t.Error("/failles?dossier=client-a : l'administrateur y voit les décisions d'autres dossiers")
	}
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
			qs := []string{"", "?dossier=client-b", "?" + url.Values{"id": {id}, "action": {id}, "q": {"secret"}, "dossier": {"-"}, "etiquette": {""}}.Encode()}
			// L'export d'audit : tout, décisions comprises, sur une longue période.
			if rt.pattern == "GET /failles/export" || rt.pattern == "GET /projets/etat.md" || rt.pattern == "GET /projets/etat" {
				qs = append(qs, "?format=json&all=1&dossier=client-b", "?format=csv&all=1", "?depuis=2000-01-01", "?depuis=2000-01-01&dossier=-")
			}
			// Le détail d'un geste ne se rend que dans sa partie de la liste (et de l'aperçu).
			for _, part := range []string{partNow, partUpkeep, partLater, partDecided} {
				if rt.pattern != "GET "+pathGeste && rt.pattern != "GET "+pathKind {
					break
				}
				qs = append(qs, "?"+url.Values{"id": {id}, paramPart: {part}}.Encode(), "?"+url.Values{"id": {id}, paramPart: {part}, paramPage: {pageApercu}}.Encode())
			}
			for _, q := range qs {
				rec := c.do(method, path+q, nil, map[string]string{"Accept": "text/html", "HX-Request": "true"})
				body := withoutEcho(rec.Body.String(), id)
				if !folderReaderRoutes[rt.pattern] && (rec.Code != http.StatusForbidden || !strings.Contains(body, "Accès limité à un dossier")) {
					t.Errorf("%s %s : %d, refus attendu", method, path+q, rec.Code)
				}
				for _, s := range tr.Names {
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
	// Une faille de l'autre dossier seulement répond comme une faille inconnue : pas d'oracle
	// d'existence.
	for _, id := range []string{tr.Elsewhere, "GHSA-zzzz-yyyy-xxxx", "CVE-2026-2222", "GHSA-xxxx-inco-nnue"} {
		if rec := c.do(http.MethodGet, "/vulns/"+id, nil, nil); rec.Code != http.StatusNotFound {
			t.Errorf("/vulns/%s : %d, 404 attendu comme pour une faille inconnue", id, rec.Code)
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
	srv, st, _ := twoFolders(t)
	adminC := sessionClient(t, srv, st, store.RoleAdmin)
	body := adminC.do(http.MethodGet, "/passkeys", nil, nil).Body.String()
	if !strings.Contains(body, `<option value="client-a">le dossier client-a (3 cibles)</option>`) {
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
