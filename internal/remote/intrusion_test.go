package remote

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/store"
)

var tR = time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)

func seedIntrusion(t *testing.T, e *env) {
	t.Helper()
	ctx := context.Background()
	obs := []store.IntrusionObs{
		{Check: "ports", Key: "tcp:0.0.0.0:22", Kind: "state", Severity: "moyenne", Title: "Port tcp 22", Fingerprint: "k"},
		{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor (UID 0)", Detail: "d"},
	}
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"ports": false, "comptes": true}, obs, tR); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveIntrusionRun(ctx, store.IntrusionRun{
		Node: "infra.vm1", StartedAt: tR, FinishedAt: tR.Add(5 * time.Second), OK: true,
		Unreadable: map[string]string{"connexions-ssh": "journal absent"}, Files: 12, Bytes: 2048, CPUms: 7,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestAPIIntrusionShape(t *testing.T) {
	e := setup(t)
	seedIntrusion(t, e)
	if code, _ := e.call("GET", "/api/v1/intrusion", "", nil); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	code, out := e.call("GET", "/api/v1/intrusion", e.session(), nil)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	n := out["nodes"].([]any)[0].(map[string]any)
	run := n["last_run"].(map[string]any)
	if n["node"] != "infra.vm1" || n["baseline"] != true || n["validated"] != false || n["pending"] != float64(1) ||
		run["files"] != float64(12) || run["bytes"] != float64(2048) || run["cpu_ms"] != float64(7) || run["duration_ms"] != float64(5000) ||
		run["ok"] != true || n["unreadable"].(map[string]any)["connexions-ssh"] != "journal absent" {
		t.Fatalf("node = %v", n)
	}
	sigs := out["signals"].([]any)
	g := sigs[0].(map[string]any)
	if len(sigs) != 1 || g["key"] != "uid0:toor" || g["severity"] != "critique" || g["change"] != "rule" || g["status"] != "open" || g["closed"] != false || g["check"] != "comptes" {
		t.Fatalf("signals = %v", sigs)
	}
	if _, out := e.call("GET", "/api/v1/intrusion?node=autre", e.session(), nil); len(out["signals"].([]any)) != 0 {
		t.Fatalf("filtre par machine : %v", out)
	}
}

func TestAPIIntrusionValidate(t *testing.T) {
	e := setup(t)
	seedIntrusion(t, e)
	if code, _ := e.call("POST", "/api/v1/intrusion/validate", "", map[string]string{"node": "infra.vm1"}); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	if code, _ := e.call("POST", "/api/v1/intrusion/validate", tok, map[string]string{}); code != 400 {
		t.Fatalf("sans machine : %d", code)
	}
	if code, _ := e.call("POST", "/api/v1/intrusion/validate", tok, map[string]string{"node": "infra.vm1"}); code != 400 {
		t.Fatalf("sans empreinte : %d", code)
	}
	if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, map[string]string{"node": "infra.vm1", "digest": "périmée"}); code != 409 || out["code"] != "stale" {
		t.Fatalf("liste changée : %d %v", code, out)
	}
	_, rep := e.call("GET", "/api/v1/intrusion", tok, nil)
	node := rep["nodes"].([]any)[0].(map[string]any)
	entries := node["pending_entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["key"] != "tcp:0.0.0.0:22" || node["pending_digest"] == "" {
		t.Fatalf("l'API doit montrer ce qu'on valide : %v", node)
	}
	if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, map[string]string{"node": "infra.vm1", "digest": node["pending_digest"].(string)}); code != 200 || out["validated"] != true {
		t.Fatalf("%d %v", code, out)
	}
	nodes, _ := e.st.IntrusionNodes(context.Background(), store.WholeFleet)
	if !nodes[0].Validated {
		t.Fatalf("%+v", nodes)
	}
}

func TestAPIIntrusionTriage(t *testing.T) {
	e := setup(t)
	seedIntrusion(t, e)
	sigs, _ := e.st.IntrusionSignals(context.Background(), store.WholeFleet, "", false)
	id := sigs[0].ID
	body := map[string]any{"id": id, "status": "false_positive", "note": "compte de maintenance"}
	if code, _ := e.call("POST", "/api/v1/intrusion/triage", "", body); code != 401 {
		t.Fatalf("sans session : %d", code)
	}
	tok := e.session()
	if code, out := e.call("POST", "/api/v1/intrusion/triage", tok, body); code != 200 || out["status"] != "false_positive" {
		t.Fatalf("%d %v", code, out)
	}
	_, out := e.call("GET", "/api/v1/intrusion", tok, nil)
	if len(out["signals"].([]any)) != 0 {
		t.Fatalf("justifiée, la règle sort des signaux actifs : %v", out["signals"])
	}
	if g := out["accepted"].([]any)[0].(map[string]any); g["accepted_at"] == "" || g["status"] != "false_positive" || g["status_note"] != "compte de maintenance" {
		t.Fatalf("signal = %v", g)
	}
	for _, b := range []map[string]any{{"id": id, "status": "fini"}, {"id": 99999, "status": "accepted"}, {"status": "accepted"}} {
		if code, _ := e.call("POST", "/api/v1/intrusion/triage", tok, b); code != 400 {
			t.Errorf("%v : %d, attendu 400", b, code)
		}
	}
}

func TestAPIIntrusionClosedFilter(t *testing.T) {
	e := setup(t)
	seedIntrusion(t, e)
	ctx := context.Background()
	// la règle disparaît au passage suivant : le signal est clos
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"comptes": true}, nil, tR.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	tok := e.session()
	if _, out := e.call("GET", "/api/v1/intrusion", tok, nil); len(out["signals"].([]any)) != 0 {
		t.Fatalf("signaux ouverts : %v", out["signals"])
	}
	if _, out := e.call("GET", "/api/v1/intrusion?closed=1", tok, nil); len(out["signals"].([]any)) != 1 {
		t.Fatalf("avec les clos : %v", out["signals"])
	}
}

// La référence en attente porte son classement : ce qui mérite un regard d'abord, les éléments
// d'origine ensuite avec leur raison ; l'empreinte est celle de la liste entière.
func TestAPIIntrusionClassification(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	obs := []store.IntrusionObs{
		{Check: "comptes", Key: "group:adm", Kind: "state", Severity: "moyenne", Title: "Groupe adm", Fingerprint: "4:", Expected: true, Reason: "groupe système (GID 4), sans membre"},
		{Check: "ports", Key: "tcp:0.0.0.0:22", Kind: "state", Severity: "moyenne", Title: "Port tcp 22", Fingerprint: "k", Reason: "ouvert à tout le réseau"},
	}
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"ports": false, "comptes": true}, obs, tR); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveIntrusionRun(ctx, store.IntrusionRun{
		Node: "infra.vm1", StartedAt: tR, FinishedAt: tR, OK: true,
		Unavailable: map[string]string{"connexions-ssh": "rien à lire"},
	}); err != nil {
		t.Fatal(err)
	}
	_, out := e.call("GET", "/api/v1/intrusion", e.session(), nil)
	n := out["nodes"].([]any)[0].(map[string]any)
	ents := n["pending_entries"].([]any)
	first, second := ents[0].(map[string]any), ents[1].(map[string]any)
	if first["key"] != "tcp:0.0.0.0:22" || first["expected"] != false || first["reason"] != "ouvert à tout le réseau" ||
		second["key"] != "group:adm" || second["expected"] != true || second["reason"] != "groupe système (GID 4), sans membre" {
		t.Fatalf("entrées = %v", ents)
	}
	if n["pending_review"] != float64(1) || n["pending_expected"] != float64(1) || n["unavailable"].(map[string]any)["connexions-ssh"] != "rien à lire" {
		t.Fatalf("node = %v", n)
	}
	pend, _ := e.st.PendingBaseline(ctx, "infra.vm1")
	if n["pending_digest"] != store.PendingDigest(pend) {
		t.Fatal("l'empreinte doit couvrir la liste entière")
	}
}

// Le parc : état de chaque machine, résumé, éléments partagés, et validation de plusieurs
// références d'un coup (toutes ou aucune).
func TestAPIIntrusionFleet(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for _, n := range []string{"web-1", "web-2"} {
		if err := intrusiontest.Pass(ctx, e.st, n, intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	tok := e.session()
	_, out := e.call("GET", "/api/v1/intrusion", tok, nil)
	fleet := out["fleet"].(map[string]any)
	if fleet["pending"] != float64(2) || fleet["healthy"] != float64(0) || fleet["summary"] != "2 machines à valider" {
		t.Fatalf("fleet = %v", fleet)
	}
	nodes := out["nodes"].([]any)
	if nodes[0].(map[string]any)["state"] != "pending" {
		t.Fatalf("state = %v", nodes[0])
	}
	shared := out["shared_pending"].([]any)
	first := shared[0].(map[string]any)
	if len(shared) != 13 || first["key"] != "user:root" || len(first["nodes"].([]any)) != 2 {
		t.Fatalf("shared_pending = %d %v", len(shared), first)
	}
	var req []map[string]string
	for _, n := range nodes {
		n := n.(map[string]any)
		req = append(req, map[string]string{"node": n["node"].(string), "digest": n["pending_digest"].(string)})
	}
	bad := []map[string]string{req[0], {"node": "web-2", "digest": "périmée"}}
	if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, map[string]any{"nodes": bad}); code != 409 || out["code"] != "stale" {
		t.Fatalf("liste changée : %d %v", code, out)
	}
	if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, map[string]any{"nodes": req}); code != 200 || len(out["nodes"].([]any)) != 2 {
		t.Fatalf("validation du parc : %d %v", code, out)
	}
	_, out = e.call("GET", "/api/v1/intrusion", tok, nil)
	if f := out["fleet"].(map[string]any); f["healthy"] != float64(2) || f["summary"] != "2 machines saines" || out["shared_pending"] != nil {
		t.Fatalf("après validation : %v", out)
	}
}

// Un écart dans l'API : avant, après, paquet et les trois étapes « ce n'est pas moi ».
func TestAPIIntrusionDelta(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	day := time.Now().Add(-24 * time.Hour)
	if err := intrusiontest.Pass(ctx, e.st, "srv", intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), day); err != nil {
		t.Fatal(err)
	}
	if err := intrusiontest.Validate(ctx, e.st, "srv", day); err != nil {
		t.Fatal(err)
	}
	files := intrusiontest.FreshDebianFiles("debian", 1)
	files["/etc/sudoers"] += "debian ALL=(ALL) NOPASSWD: ALL\n"
	if err := intrusiontest.Pass(ctx, e.st, "srv", intrusiontest.NewMachine(files), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, out := e.call("GET", "/api/v1/intrusion", e.session(), nil)
	g := out["signals"].([]any)[0].(map[string]any)
	steps, _ := g["not_me"].([]any)
	if g["change"] != "modified" || g["package"] != "sudo" || !strings.HasPrefix(g["before"].(string), "livré par le paquet sudo") ||
		!strings.HasPrefix(g["after"].(string), "fichier du paquet sudo, modifié") || len(steps) != 3 {
		t.Fatalf("signal = %v", g)
	}
	if g["verify"] != "dpkg --verify sudo && cat /etc/sudoers" || !strings.Contains(g["undo"].(string), "visudo -f /etc/sudoers") {
		t.Fatalf("vérifier, revenir : %q, %q", g["verify"], g["undo"])
	}
	if n := out["nodes"].([]any)[0].(map[string]any); n["state"] != "watch" || out["fleet"].(map[string]any)["summary"] != "1 machine à regarder" {
		t.Fatalf("état : %v %v", n["state"], out["fleet"])
	}
}

// Validation par lots (keys) : pending_lots donne chaque lot, ses clés et son digest ; un lot
// validé laisse le reste en attente, la machine passe sous surveillance (monitored).
func TestAPIIntrusionValidateLots(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	obs := []store.IntrusionObs{
		{Check: "connexions-ssh", Key: "ssh:alice@203.0.113.1", Kind: "state", Severity: "moyenne", Title: "Connexion SSH de alice depuis 203.0.113.1", Fingerprint: "a"},
		{Check: "connexions-ssh", Key: "ssh:alice@203.0.113.2", Kind: "state", Severity: "moyenne", Title: "Connexion SSH de alice depuis 203.0.113.2", Fingerprint: "b"},
		{Check: "cles-ssh", Key: "key:root:SHA256:x", Kind: "state", Severity: "haute", Title: "Clé SSH autorisée pour root", Fingerprint: "x", Path: "/root/.ssh/authorized_keys"},
	}
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"connexions-ssh": false, "cles-ssh": true}, obs, tR); err != nil {
		t.Fatal(err)
	}
	tok := e.session()
	_, out := e.call("GET", "/api/v1/intrusion", tok, nil)
	n := out["nodes"].([]any)[0].(map[string]any)
	lots := n["pending_lots"].([]any)
	ssh, key := lots[0].(map[string]any), lots[1].(map[string]any)
	if len(lots) != 2 || ssh["id"] != "ssh:alice" || ssh["single"] != false || ssh["count"] != float64(2) || ssh["title"] != "Connexions SSH de alice depuis 2 adresses" ||
		key["single"] != true || len(key["keys"].([]any)) != 1 || n["monitored"] != false {
		t.Fatalf("pending_lots = %v", lots)
	}
	if ent := n["pending_entries"].([]any)[0].(map[string]any); ent["lot"] == "" || ent["lot"] == nil {
		t.Fatalf("chaque élément dit son lot : %v", ent)
	}
	half := map[string]any{"node": "infra.vm1", "keys": ssh["keys"].([]any)[:1], "digest": ssh["digest"]}
	if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, half); code != 409 || out["code"] != "stale" {
		t.Fatalf("un lot se valide entier : %d %v", code, out)
	}
	req := map[string]any{"node": "infra.vm1", "keys": ssh["keys"], "digest": ssh["digest"]}
	if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, req); code != 200 || out["node"] != "infra.vm1" || out["validated"] != true {
		t.Fatalf("validation du lot : %d %v", code, out)
	}
	_, out = e.call("GET", "/api/v1/intrusion", tok, nil)
	n = out["nodes"].([]any)[0].(map[string]any)
	if n["monitored"] != true || n["validated"] != false || n["pending"] != float64(1) || len(n["pending_lots"].([]any)) != 1 {
		t.Fatalf("après le lot : %v", n)
	}
}

// Le propriétaire relit la référence de son principal et veut tout valider sauf quelques
// lignes (deux ports à fermer d'abord) : except (ou only) valide une sélection de la liste
// relue, liée à son pending_digest. Ce qui est laissé de côté attend et signale s'il change.
func TestAPIIntrusionValidateSelection(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	port := func(p, fp string) store.IntrusionObs {
		return store.IntrusionObs{Check: "ports", Key: "port:tcp:0.0.0.0:" + p, Kind: "state", Severity: "haute", Title: "Port tcp en écoute : 0.0.0.0:" + p, Fingerprint: fp}
	}
	obs := []store.IntrusionObs{
		{Check: "comptes", Key: "user:root", Kind: "state", Severity: "haute", Title: "Compte root", Fingerprint: "0:0:/root:/bin/bash"},
		{Check: "comptes", Key: "group:daemon", Kind: "state", Severity: "moyenne", Title: "Groupe daemon", Fingerprint: "1:", Expected: true, Reason: "groupe système (GID 1), sans membre"},
		{Check: "cles-ssh", Key: "key:root:SHA256:x", Kind: "state", Severity: "haute", Title: "Clé SSH autorisée pour root", Fingerprint: "x", Path: "/root/.ssh/authorized_keys"},
		port("22", "sshd"), port("6379", "redis"), port("9000", "inconnu"),
	}
	ran := map[string]bool{"comptes": true, "cles-ssh": true, "ports": true}
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", ran, obs, tR); err != nil {
		t.Fatal(err)
	}
	tok := e.session()
	_, out := e.call("GET", "/api/v1/intrusion", tok, nil)
	digest := out["nodes"].([]any)[0].(map[string]any)["pending_digest"].(string)
	call := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		return e.call("POST", "/api/v1/intrusion/validate", tok, body)
	}
	aside := []string{"port:tcp:0.0.0.0:6379", "port:tcp:0.0.0.0:9000"}

	for _, c := range []struct {
		name string
		body map[string]any
		code int
	}{
		{"liste périmée", map[string]any{"node": "infra.vm1", "digest": "périmée", "except": aside}, 409},
		{"clé inconnue", map[string]any{"node": "infra.vm1", "digest": digest, "except": []string{"port:tcp:0.0.0.0:1"}}, 400},
		{"only et except", map[string]any{"node": "infra.vm1", "digest": digest, "except": aside, "only": []string{"user:root"}}, 400},
		{"sélection et lot", map[string]any{"node": "infra.vm1", "digest": digest, "except": aside, "keys": []string{"user:root"}}, 400},
		{"rien à valider", map[string]any{"node": "infra.vm1", "digest": digest, "except": []string{"user:root", "group:daemon", "key:root:SHA256:x", "port:tcp:0.0.0.0:22", aside[0], aside[1]}}, 400},
		// Un champ présent mais vide n'est pas un champ absent : ni « tout », ni « rien ».
		{"only vide", map[string]any{"node": "infra.vm1", "digest": digest, "only": []string{}}, 400},
		{"except vide", map[string]any{"node": "infra.vm1", "digest": digest, "except": []string{}}, 400},
		{"keys vide", map[string]any{"node": "infra.vm1", "digest": digest, "keys": []string{}}, 400},
		{"except vide dans nodes", map[string]any{"nodes": []map[string]any{{"node": "infra.vm1", "digest": digest, "except": []string{}}}}, 400},
		// null (une tranche nil d'un client Go) est présent : refusé comme [], jamais « tout ».
		{"only null", map[string]any{"node": "infra.vm1", "digest": digest, "only": nil}, 400},
		{"except null", map[string]any{"node": "infra.vm1", "digest": digest, "except": nil}, 400},
		{"keys null", map[string]any{"node": "infra.vm1", "digest": digest, "keys": nil}, 400},
		{"except null dans nodes", map[string]any{"nodes": []map[string]any{{"node": "infra.vm1", "digest": digest, "except": nil}}}, 400},
		{"deux entrées pour la machine", map[string]any{"nodes": []map[string]any{
			{"node": "infra.vm1", "digest": digest, "except": aside}, {"node": "infra.vm1", "digest": digest, "only": aside},
		}}, 400},
	} {
		if code, out := call(c.body); code != c.code {
			t.Errorf("%s : %d %v, %d attendu", c.name, code, out, c.code)
		}
	}
	if n, _ := e.st.PendingBaseline(ctx, "infra.vm1"); len(n) != 6 {
		t.Fatalf("un refus ne valide rien : %d en attente", len(n))
	}

	// Un appareil limité à un dossier ne valide rien : route de toute la flotte.
	if code, _ := e.call("POST", "/api/v1/intrusion/validate", e.folderSession("client-a"), map[string]any{"node": "infra.vm1", "digest": digest, "except": aside}); code != 403 {
		t.Fatalf("appareil limité : %d, refus attendu", code)
	}

	code, out := call(map[string]any{"node": "infra.vm1", "digest": digest, "except": aside})
	if code != 200 || out["validated"] != true || out["pending"] != float64(2) {
		t.Fatalf("tout sauf deux ports : %d %v", code, out)
	}
	_, out = e.call("GET", "/api/v1/intrusion", tok, nil)
	n := out["nodes"].([]any)[0].(map[string]any)
	if n["monitored"] != true || n["validated"] != false || n["pending"] != float64(2) {
		t.Fatalf("après la sélection : %v", n)
	}

	// Un port laissé de côté change au passage suivant : il signale, sans être validé pour
	// autant ; un port validé qui change aussi.
	obs[4], obs[5] = port("6379", "autre-programme"), port("9000", "inconnu")
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", ran, obs, tR.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	sigs, err := e.st.IntrusionSignals(ctx, store.WholeFleet, "infra.vm1", false)
	if err != nil || len(sigs) != 1 || sigs[0].Key != aside[0] || sigs[0].Change != "modified" {
		t.Fatalf("le port laissé de côté qui change signale : %+v %v", sigs, err)
	}

	// only : le reste, exactement, avec le nouveau pending_digest.
	_, out = e.call("GET", "/api/v1/intrusion", tok, nil)
	digest = out["nodes"].([]any)[0].(map[string]any)["pending_digest"].(string)
	if code, out := call(map[string]any{"node": "infra.vm1", "digest": digest, "only": aside[1:]}); code != 200 || out["pending"] != float64(1) {
		t.Fatalf("only : %d %v", code, out)
	}
}

// Argonis Desktop sonde le serveur avant d'envoyer une sélection : un serveur d'avant only et
// except les ignorerait et validerait toute la liste. La sonde (keys avec only) doit recevoir
// 400 invalid_request de validatePairs, avant la base, sur une machine connue ou non ; un
// ancien serveur répond 409 ou 404. Changer ce code ou cet ordre casse le desktop.
func TestAPIIntrusionValidateSelectionProbe(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	obs := []store.IntrusionObs{{Check: "comptes", Key: "user:root", Kind: "state", Severity: "haute", Title: "Compte root", Fingerprint: "0:0:/root:/bin/bash"}}
	if _, err := e.st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"comptes": true}, obs, tR); err != nil {
		t.Fatal(err)
	}
	tok := e.session()
	for _, node := range []string{"infra.vm1", "inconnue"} {
		probe := map[string]any{"node": node, "digest": "sonde-selection", "keys": []string{"sonde"}, "only": []string{"sonde"}}
		if code, out := e.call("POST", "/api/v1/intrusion/validate", tok, probe); code != 400 || out["code"] != "invalid_request" {
			t.Errorf("sonde sur %s : %d %v, 400 invalid_request attendu", node, code, out)
		}
	}
	if pend, err := e.st.PendingBaseline(ctx, "infra.vm1"); err != nil || len(pend) != 1 {
		t.Fatalf("la sonde ne valide rien : %d en attente, %v", len(pend), err)
	}
}

// Le programme qui écoute un port sort dans la liste à relire, son lot et le signal d'un port
// apparu (champ program, ajouté), et le remède le nomme ; sans programme, rien n'est écrit.
func TestAPIIntrusionPortProgram(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	port := func(key, program string) store.IntrusionObs {
		return store.IntrusionObs{Check: "ports", Key: key, Kind: "state", Severity: "haute", Title: "Port " + key, Fingerprint: key, Program: program}
	}
	ran := map[string]bool{"ports": false}
	if _, err := e.st.RecordIntrusion(ctx, "srv1", ran, []store.IntrusionObs{port("tcp:0.0.0.0:22", "sshd, unité ssh.service, paquet openssh-server"), port("tcp:0.0.0.0:21027", "")}, tR); err != nil {
		t.Fatal(err)
	}
	_, out := e.call("GET", "/api/v1/intrusion", e.session(), nil)
	n := out["nodes"].([]any)[0].(map[string]any)
	byKey := map[string]map[string]any{}
	for _, x := range n["pending_entries"].([]any) {
		byKey[x.(map[string]any)["key"].(string)] = x.(map[string]any)
	}
	ssh, other := byKey["tcp:0.0.0.0:22"], byKey["tcp:0.0.0.0:21027"]
	if ssh["program"] != "sshd, unité ssh.service, paquet openssh-server" || !strings.Contains(ssh["if_not_mine"].(string), "systemctl disable --now ssh.service") {
		t.Fatalf("élément nommé : %v", ssh)
	}
	if _, ok := other["program"]; ok || !strings.Contains(other["if_not_mine"].(string), `ss -lntup "sport = :21027"`) {
		t.Fatalf("élément sans programme : %v", other)
	}
	var lotProgram any
	for _, l := range n["pending_lots"].([]any) {
		if l := l.(map[string]any); l["keys"].([]any)[0] == "tcp:0.0.0.0:22" {
			lotProgram = l["program"]
		}
	}
	if lotProgram != "sshd, unité ssh.service, paquet openssh-server" {
		t.Fatalf("lot : %v", lotProgram)
	}
	if err := intrusiontest.Validate(ctx, e.st, "srv1", tR); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RecordIntrusion(ctx, "srv1", ran, []store.IntrusionObs{
		port("tcp:0.0.0.0:22", ""), port("tcp:0.0.0.0:21027", ""),
		port("tcp:0.0.0.0:4444", "nc, exécutable hors paquet : /tmp/.x/nc"),
	}, tR.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, out = e.call("GET", "/api/v1/intrusion", e.session(), nil)
	sigs := out["signals"].([]any)
	g := sigs[0].(map[string]any)
	if len(sigs) != 1 || g["program"] != "nc, exécutable hors paquet : /tmp/.x/nc" ||
		!strings.HasPrefix(g["not_me"].([]any)[0].(string), `Arrêtez nc (ss -lntup "sport = :4444" donne son PID), et bloquez le port 4444`) {
		t.Fatalf("port apparu : %v", g)
	}
}
