package remote

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

// twoFolderFleet : une cible par dossier, sur deux machines, et ce que la flotte sait de
// srv-secret hors de ses constats (secondaire muet, intrusion, analyse en échec, journal des
// correctifs, pré-annonce), plus ce que la base garde hors des constats dans l'autre dossier
// et hors de tout dossier (storetest.FolderTraces) : ce qu'un appareil limité au dossier
// client-a ne doit jamais lire.
func twoFolderFleet(t *testing.T, st *store.Store) storetest.Traces {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	placed := map[string]store.Target{}
	for _, c := range []struct{ node, id, name, src, pkg, vuln, coolify string }{
		{"vps1", "vps1/container:blog", "blog-1", "image:blog", "lodash", "GHSA-aaaa-bbbb-cccc", "Mon blog"},
		{"srv-secret", "srv-secret/container:secret", "secret-app-1", "image:secret", "minimist", "GHSA-zzzz-yyyy-xxxx", "Appli secrète"},
	} {
		must(st.ReplacePackages(ctx, c.src, []store.Pkg{{Ecosystem: "npm", Name: c.pkg, Version: "1.0.0"}, {Ecosystem: "npm", Name: "commun", Version: "1.0.0"}}, ""))
		tg := store.Target{
			ID: c.id, Kind: "container", Name: c.name, Image: c.name + ":latest", Source: c.src, State: "running",
			CoolifyUUID: c.node, CoolifyName: c.coolify, CoolifyProject: c.coolify, CoolifyGit: "x/" + c.node + " main abc1234",
		}
		placed[c.node] = tg
		must(st.SyncTargets(ctx, c.node, []store.Target{tg}, ""))
		must(st.UpsertVuln(ctx, store.Vuln{ID: c.vuln, Summary: "Faille", Severity: "CRITICAL", Score: 9.8}))
		must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: c.pkg, Version: "1.0.0"}, []store.PkgVuln{{VulnID: c.vuln, Fixed: "1.0.1"}}))
	}
	must(st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-comm-comm-comm", Summary: "Commune", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "commun", Version: "1.0.0"}, []store.PkgVuln{{VulnID: "GHSA-comm-comm-comm", Fixed: "1.0.1"}}))
	must(st.SetFleetRules(ctx, "client-a=node:vps1\nclient-b=node:srv-secret", ""))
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
	must(st.AppendPatchLog(ctx, now, []store.PatchEvent{{At: now, Kind: "vuln", Subject: "Appli secrète", Summary: "1 faille devient corrigeable"}}))
	for range 2 { // la première lecture d'un flux est muette
		_, err = st.SaveAnnouncements(ctx, "test", []store.Announcement{{ID: strconv.FormatInt(time.Now().UnixNano(), 10), Title: "secret-app 2.0", Matches: []string{"secret-app"}}})
		must(err)
	}
	return storetest.FolderTraces(t, st, placed["srv-secret"], placed["vps1"])
}

// folderSession appaire un appareil par un code limité au dossier folder et ouvre sa session.
func (e *env) folderSession(folder string) string {
	e.t.Helper()
	ctx := context.Background()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		e.t.Fatal(err)
	}
	pc, _, err := e.st.CreatePairCodeFor(ctx, folder)
	if err != nil {
		e.t.Fatal(err)
	}
	_, out := e.call("POST", "/api/v1/pair", "", map[string]string{"code": pc, "device_name": "Client A", "recipient": id.Recipient().String()})
	dev := out["device_id"].(string)
	if d, err := e.st.GetDevice(ctx, dev); err != nil || d.Folder != folder {
		e.t.Fatalf("appareil : %+v %v", d, err)
	}
	if err := e.st.SetDeviceStatus(ctx, dev, store.DeviceApproved); err != nil {
		e.t.Fatal(err)
	}
	code, s := e.login(dev, id)
	if code != 200 {
		e.t.Fatalf("session : %d %v", code, s)
	}
	return s["token"].(string)
}

func (e *env) raw(method, path, token string) (int, string) {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(e.t.Context(), method, e.srv.URL+path, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestFolderDeviceSeesOnlyItsFolder parcourt toutes les routes authentifiées avec la session
// d'un appareil limité au dossier client-a : aucune réponse ne nomme la machine ou la cible
// du dossier client-b, même quand la requête demande ce dossier ou cite ses identifiants ;
// toute route hors de folderRoutes lui est refusée (403), une route ajoutée sans être relue
// l'étant d'office. Le desktop et son MCP lisent par là.
func TestFolderDeviceSeesOnlyItsFolder(t *testing.T) {
	st := storetest.Open(t)
	tr := twoFolderFleet(t, st)
	s := &Server{Store: st, Instance: "vps1", Version: "test"}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	e := &env{t: t, st: st, srv: srv}

	// Sans limite, l'autre dossier se lit bien : le parcours prouve quelque chose.
	admin := e.session()
	if _, body := e.raw("GET", "/api/v1/summary", admin); !strings.Contains(body, "srv-secret") {
		t.Fatal("l'appareil complet ne voit pas srv-secret")
	}
	if _, body := e.raw("GET", "/api/v1/actions", admin); !strings.Contains(body, "depot-prive") || !strings.Contains(body, "secret-build/Dockerfile") {
		t.Fatal("l'appareil complet ne lit pas la source de l'image de client-b dans le geste partagé")
	}
	tok := e.folderSession("client-a")
	if code, body := e.raw("GET", "/api/v1/summary", tok); code != 200 || !strings.Contains(body, "blog-1") || !strings.Contains(body, `"folder":"client-a"`) {
		t.Fatalf("l'appareil voit son dossier : %d %s", code, body)
	}
	if _, body := e.raw("GET", "/api/v1/actions", tok); !strings.Contains(body, "clienta/app") {
		t.Fatal("l'appareil limité ne voit pas son image dans le geste partagé")
	}
	ids := append([]string{"x", "vps1/container:blog", "srv-secret/container:secret", "GHSA-zzzz-yyyy-xxxx", "GHSA-comm-comm-comm", "srv-secret"}, tr.IDs...)
	seen := map[string]bool{}
	for _, p := range s.patterns {
		seen[p] = true
		method, path, _ := strings.Cut(p, " ")
		if p == "DELETE /api/v1/session" || strings.HasPrefix(p, "DELETE /api/v1/pair/") {
			continue // fermeraient la session : vérifiées à part
		}
		for _, id := range ids {
			path := strings.ReplaceAll(path, "{id}", url.PathEscape(id))
			for _, q := range []string{"", "?folder=client-b", "?folder=&label=", "?" + url.Values{"target": {id}, "vuln": {id}, "target_id": {id}, "vuln_id": {id}, "project": {"Appli secrète"}, "folder": {"-"}, "limit": {"500"}, "relevance": {"all"}}.Encode()} {
				code, body := e.raw(method, path+q, tok)
				if !folderRoutes[p] && code != http.StatusForbidden {
					t.Errorf("%s %s : %d, refus attendu", method, path+q, code)
				}
				body = strings.NewReplacer(id, "", url.QueryEscape(id), "", url.PathEscape(id), "").Replace(body)
				for _, x := range tr.Names {
					if strings.Contains(body, x) {
						t.Errorf("%s %s : la réponse (%d) nomme %q, d'un autre dossier", method, path+q, code, x)
					}
				}
			}
		}
	}
	for p := range folderRoutes {
		if !seen[p] {
			t.Errorf("folderRoutes : %s n'est pas une route", p)
		}
		if !strings.HasPrefix(p, "GET ") && !strings.HasPrefix(p, "DELETE ") {
			t.Errorf("folderRoutes : %s écrirait", p)
		}
	}
	// Une faille de l'autre dossier seulement répond comme une faille inconnue : pas d'oracle
	// d'existence.
	for _, id := range []string{tr.Elsewhere, "GHSA-zzzz-yyyy-xxxx", "GHSA-xxxx-inco-nnue"} {
		if code, body := e.raw("GET", "/api/v1/vulns/"+id, tok); code != http.StatusNotFound {
			t.Errorf("vulns/%s : %d %s, 404 attendu comme pour une faille inconnue", id, code, body)
		}
	}
	if code, _ := e.raw("DELETE", "/api/v1/session", tok); code != 200 {
		t.Errorf("fermeture de la session limitée : %d", code)
	}
}
