package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/intrusion/intrusiontest"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

var tI = time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC)

func intrusionServer(t *testing.T) (*store.Store, http.Handler) {
	t.Helper()
	st := storetest.Open(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	return st, srv.Handler()
}

func stateObs(key, fp string) store.IntrusionObs {
	return store.IntrusionObs{Check: "ports", Key: key, Kind: "state", Severity: "moyenne", Title: "Port " + key, Fingerprint: fp}
}

func seedRun(t *testing.T, st *store.Store, node string, r store.IntrusionRun) {
	t.Helper()
	r.Node, r.StartedAt, r.FinishedAt = node, tI, tI.Add(42*time.Second)
	if err := st.SaveIntrusionRun(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

func rec(t *testing.T, st *store.Store, node string, obs ...store.IntrusionObs) {
	t.Helper()
	if _, err := st.RecordIntrusion(context.Background(), node, map[string]bool{"ports": false}, obs, tI); err != nil {
		t.Fatal(err)
	}
}

func TestIntrusionsPageShowsPendingBaseline(t *testing.T) {
	st, h := intrusionServer(t)
	expected := store.IntrusionObs{
		Check: "ports", Key: "udp:0.0.0.0:68", Kind: "state", Severity: "moyenne", Title: "Port dhcp", Fingerprint: "k3",
		Expected: true, Reason: "livré par le paquet isc-dhcp-client, non modifié",
	}
	review := stateObs("tcp:0.0.0.0:22", "k1")
	review.Reason = "ouvert à tout le réseau, d'ordinaire SSH"
	rec(t, st, "infra.vm1", review, stateObs("tcp:0.0.0.0:6443", "k2"), expected)
	seedRun(t, st, "infra.vm1", store.IntrusionRun{OK: true, Files: 17, Bytes: 4096, CPUms: 12})
	code, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"infra.vm1", "Référence à valider sur 1 machine", "Port tcp:0.0.0.0:22",
		"d&#39;ordinaire SSH", "Port tcp:0.0.0.0:6443", "1 élément d&#39;origine", "isc-dhcp-client", "Valider la sélection", "17 fichiers", "12 ms",
		"1 élément en 1 lot, à valider d'un clic ; 2 éléments à regarder un par un",
	} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("page sans %q (code %d)", want, code)
		}
	}
	// le lot d'origine est coché d'avance et replié ; ce qui est à regarder vient après, décoché
	i, j := strings.Index(body, "Port dhcp"), strings.Index(body, "Port tcp:0.0.0.0:22")
	if i < 0 || j < i || !strings.Contains(body[:i], "<details") || !strings.Contains(body[:i], "checked") {
		t.Error("le lot d'origine doit être replié et coché d'avance")
	}
	if strings.Contains(body[j:], "checked") {
		t.Error("ce qui est à regarder un par un ne doit pas être coché d'avance")
	}
}

// Les titres : une seule information principale, la plus importante.
func TestIntrusionsHeadline(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	pend, _ := st.PendingBaseline(ctx, "infra.vm1")
	_ = st.ValidateIntrusionBaseline(ctx, "infra.vm1", store.PendingDigest(pend), tI)
	recent := store.IntrusionRun{
		Node: "infra.vm1", StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour), OK: true,
		Unavailable: map[string]string{"connexions-ssh": "ni /var/log/auth.log, ni journal de systemd lisible d'ici"},
	}
	if err := st.SaveIntrusionRun(ctx, recent); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{"Rien d'anormal sur 1 machine", "connexions SSH ne sont pas suivies", "indisponible ici"} {
		if !strings.Contains(body, want) {
			t.Errorf("machine saine, SSH indisponible : page sans %q", want)
		}
	}
	if strings.Contains(body, "non vérifiée") {
		t.Error("un contrôle indisponible ici ne rend pas la machine non vérifiée")
	}
	if _, err := st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"ports": false}, []store.IntrusionObs{stateObs("a", "1"), stateObs("b", "2")}, tI.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/intrusions", nil)
	if !strings.Contains(body, "<em>1</em> signal à regarder") {
		t.Errorf("un signal ouvert doit faire le titre : %s", body)
	}
}

func TestIntrusionsPageShowsUnreadable(t *testing.T) {
	st, h := intrusionServer(t)
	seedRun(t, st, "infra.vm1", store.IntrusionRun{
		OK: true, Incomplete: true,
		Unreadable: map[string]string{"connexions-ssh": "journal d'authentification absent"}, Skipped: []string{"cron"},
	})
	seedRun(t, st, "infra.vm2", store.IntrusionRun{OK: false, Message: "aucun contrôle n'a pu s'exécuter : machine injoignable ?"})
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"journal d&#39;authentification absent", "Contrôle des connexions SSH impossible", "incomplet", "cron", "machine injoignable",
		"<em>2</em> machines non vérifiées",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	if strings.Contains(body, "Rien d'anormal") {
		t.Error("une machine jamais lue ne doit pas être déclarée propre")
	}
}

// La tuile d'une machine dont le contrôle a échoué le dit, même si sa référence reste à valider.
func TestIntrusionTilePutsFailureFirst(t *testing.T) {
	failed := intrusionMachine{Node: "vm", Baseline: true, Unverified: true}
	if got := failed.tile().Label; got != "non vérifiée" {
		t.Errorf("tuile : %s", got)
	}
}

func TestIntrusionsEmptyState(t *testing.T) {
	_, h := intrusionServer(t)
	code, body, _ := get(t, h, "GET", "/intrusions", nil)
	if code != 200 || !strings.Contains(body, "Aucun contrôle") {
		t.Fatalf("%d %s", code, body)
	}
}

func TestIntrusionsValidateRequiresHX(t *testing.T) {
	st, h := intrusionServer(t)
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	if w := post(t, h, "/intrusions/validate", url.Values{"node": {"infra.vm1"}}, false); w.Code != http.StatusForbidden {
		t.Fatalf("sans HX-Request : %d", w.Code)
	}
}

func TestIntrusionsValidateWrites(t *testing.T) {
	st, h := intrusionServer(t)
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	pend, _ := st.PendingBaseline(context.Background(), "infra.vm1")
	w := post(t, h, "/intrusions/validate", url.Values{"node": {"infra.vm1"}, "digest": {store.PendingDigest(pend)}}, true)
	if w.Code != http.StatusOK || w.Header().Get("HX-Refresh") != "true" || w.Body.String() != "Référence de infra.vm1 validée : la machine est surveillée." {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	nodes, _ := st.IntrusionNodes(context.Background(), store.WholeFleet)
	if len(nodes) != 1 || !nodes[0].Validated {
		t.Fatalf("%+v", nodes)
	}
	if w := post(t, h, "/intrusions/validate", url.Values{}, true); w.Code != http.StatusBadRequest {
		t.Fatalf("sans machine : %d", w.Code)
	}
}

func TestIntrusionsCheckDepositsRequest(t *testing.T) {
	st, h := intrusionServer(t)
	if w := post(t, h, "/intrusions/check", url.Values{}, false); w.Code != http.StatusForbidden {
		t.Fatalf("sans HX-Request : %d", w.Code)
	}
	if w := post(t, h, "/intrusions/check", url.Values{}, true); w.Code != http.StatusOK || !strings.HasPrefix(w.Body.String(), "Contrôle demandé") {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
	if v, _ := st.Meta(context.Background(), store.MetaIntrusionRequest); v == "" {
		t.Fatal("la demande doit être déposée pour le collecteur")
	}
}

func TestIntrusionsTriageAccepted(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	pend, _ := st.PendingBaseline(ctx, "infra.vm1")
	_ = st.ValidateIntrusionBaseline(ctx, "infra.vm1", store.PendingDigest(pend), tI)
	fresh, _ := st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"ports": false}, []store.IntrusionObs{stateObs("a", "1"), stateObs("b", "2")}, tI.Add(time.Hour))
	if len(fresh) != 1 {
		t.Fatalf("fresh = %+v", fresh)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if !strings.Contains(body, "Nouveau : Port b") {
		t.Fatalf("signal absent : %s", body)
	}
	form := url.Values{"id": {itoa(fresh[0].ID)}, "status": {"accepted"}, "note": {"ajout prévu"}}
	if w := post(t, h, "/intrusions/triage", form, true); w.Code != http.StatusNoContent {
		t.Fatalf("%d", w.Code)
	}
	if s, _ := st.IntrusionSignals(ctx, store.WholeFleet, "", false); len(s) != 0 {
		t.Fatalf("signal toujours ouvert : %+v", s)
	}
	form.Set("status", "bidon")
	if w := post(t, h, "/intrusions/triage", form, true); w.Code != http.StatusBadRequest {
		t.Fatalf("statut inconnu : %d", w.Code)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// lotValues : les cases de validation de la page (« empreinte:lot ») ; checked : seulement
// celles cochées d'avance.
func lotValues(body string, checked bool) []string {
	var out []string
	for _, m := range regexp.MustCompile(`name="lot" value="([^"]+)"( checked)?`).FindAllStringSubmatch(body, -1) {
		if !checked || m[2] != "" {
			out = append(out, html.UnescapeString(m[1]))
		}
	}
	return out
}

func TestIntrusionsEscapesHTML(t *testing.T) {
	st, h := intrusionServer(t)
	_, err := st.RecordIntrusion(context.Background(), "infra.vm1", map[string]bool{"comptes": true}, []store.IntrusionObs{
		{Check: "comptes", Key: "x", Kind: "rule", Severity: "critique", Title: "<script>alert(1)</script>", Detail: "<b>x</b>"},
	}, tI)
	if err != nil {
		t.Fatal(err)
	}
	seedRun(t, st, "infra.vm1", store.IntrusionRun{OK: true})
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if strings.Contains(body, "<script>alert(1)</script>") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("le titre d'un signal doit être échappé")
	}
}

func TestIntrusionsValidateRefusesStaleList(t *testing.T) {
	st, h := intrusionServer(t)
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	seen, _ := st.PendingBaseline(context.Background(), "infra.vm1")
	rec(t, st, "infra.vm1", stateObs("a", "1"), stateObs("evil", "9")) // arrivé après l'affichage
	w := post(t, h, "/intrusions/validate", url.Values{"node": {"infra.vm1"}, "digest": {store.PendingDigest(seen)}}, true)
	if w.Code != http.StatusConflict || w.Header().Get("HX-Refresh") != "true" {
		t.Fatalf("liste changée : %d, la page doit se relire", w.Code)
	}
	if w := post(t, h, "/intrusions/validate", url.Values{"node": {"infra.vm1"}}, true); w.Code != http.StatusBadRequest {
		t.Fatalf("sans empreinte : %d", w.Code)
	}
	nodes, _ := st.IntrusionNodes(context.Background(), store.WholeFleet)
	if nodes[0].Validated {
		t.Fatal("rien ne doit être validé")
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if !regexp.MustCompile(`name="lot" value="[0-9a-f]{24}:`).MatchString(body) {
		t.Fatal("chaque lot doit porter l'empreinte de ce qui est affiché")
	}
}

// Un passage ancien (machine arrêtée depuis des jours, collecteur à l'arrêt) n'est jamais « propre ».
func TestIntrusionsOldRunIsNotClean(t *testing.T) {
	st, h := intrusionServer(t)
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	pend, _ := st.PendingBaseline(context.Background(), "infra.vm1")
	_ = st.ValidateIntrusionBaseline(context.Background(), "infra.vm1", store.PendingDigest(pend), tI)
	old := time.Now().Add(-4 * 24 * time.Hour)
	if err := st.SaveIntrusionRun(context.Background(), store.IntrusionRun{Node: "infra.vm1", StartedAt: old, FinishedAt: old.Add(time.Second), OK: true}); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if strings.Contains(body, "Rien d'anormal") || !strings.Contains(body, "trop ancien") || !strings.Contains(body, "non vérifiée") {
		t.Fatalf("un passage vieux de 4 jours ne doit pas passer pour propre : %s", body)
	}
}

// Une machine non vérifiée dit pourquoi, une seule fois : à côté de son état, ou sur la ligne de
// son passage (échec, contrôle impossible) quand celle-ci le dit déjà.
func TestIntrusionsUnverifiedSaysWhy(t *testing.T) {
	st, h := intrusionServer(t)
	now := time.Now()
	for node, r := range map[string]store.IntrusionRun{
		"vm.ssh":  {OK: true, Unreadable: map[string]string{"connexions-ssh": "machine virtuelle : son journal ne se lit que de l'intérieur"}},
		"vm.down": {OK: false, Message: "machine arrêtée"},
		"vm.slow": {OK: true, Incomplete: true},
	} {
		r.Node, r.StartedAt, r.FinishedAt = node, now, now
		if err := st.SaveIntrusionRun(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"Contrôle des connexions SSH impossible : machine virtuelle : son journal ne se lit que de l&#39;intérieur",
		"machine arrêtée", "passage incomplet (budget de temps épuisé)", "<em>3</em> machines non vérifiées",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	for _, once := range []string{"connexions SSH impossible", "machine arrêtée", "passage incomplet"} {
		if n := strings.Count(body, once); n != 1 {
			t.Errorf("%q dit %d fois", once, n)
		}
	}
}

// Un serveur Debian neuf se met en route d'un geste : la page compte les éléments attendus
// et ceux à regarder, regroupe les lignes semblables, replie les attendus, et un seul bouton
// valide le tout ; ensuite la machine est saine.
func TestIntrusionsFreshServerOnboarding(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	if err := intrusiontest.Pass(ctx, st, "srv-neuf", intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"107 éléments en 2 lots, à valider d'un clic ; 11 éléments à regarder un par un", // le port 22 (IPv4 et IPv6) : une ligne,
		"Fichier de démarrage ou d&#39;accès : /etc/pam.d/common-account",                // contenu factice : pam-auth-update ne l'a pas écrit
		"Port tcp en écoute : 0.0.0.0:22, [::]:22",
		"106 éléments d&#39;origine",
		"sans droit d&#39;administration", // groupes de l'installateur, repliés
		"Connexions SSH de debian depuis 1 adresse",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	if n := strings.Count(body, `hx-post="/intrusions/validate"`); n != 1 {
		t.Fatalf("%d boutons de validation, un seul attendu", n)
	}
	// Un lot vide ou illisible est une demande fausse (400), pas une liste qui a changé (409).
	for _, bad := range []string{"", ":", "sans-deux-points", "abc:", ":ssh:debian"} {
		w := post(t, h, "/intrusions/validate", url.Values{"node": {"srv-neuf"}, "lots": {"1"}, "lot": {bad}}, true)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "illisible") {
			t.Errorf("lot %q : %d %s, 400 « illisible » attendu", bad, w.Code, w.Body)
		}
	}
	form := url.Values{"node": {"srv-neuf"}, "lots": {"1"}, "lot": lotValues(body, false)}
	if w := post(t, h, "/intrusions/validate", form, true); w.Code >= 300 {
		t.Fatalf("validation : %d %s", w.Code, w.Body)
	}
	if _, body, _ = get(t, h, "GET", "/intrusions", nil); !strings.Contains(body, "Rien d'anormal sur 1 machine") {
		t.Fatalf("après validation, machine saine attendue")
	}
}

// Plusieurs serveurs semblables : un résumé du parc en tête, ce qu'ils ont à l'identique se
// relit une fois, ce qui est propre à l'un est listé sous son nom, et un seul bouton valide
// toutes les références.
func TestIntrusionsFleetReview(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	now := time.Now()
	fresh := func() *intrusiontest.Machine { return intrusiontest.FreshDebian("debian", 1, "203.0.113.10") }
	for _, n := range []string{"web-1", "web-2"} {
		if err := intrusiontest.Pass(ctx, st, n, fresh(), now); err != nil {
			t.Fatal(err)
		}
	}
	web3 := intrusiontest.FreshDebianFiles("debian", 1)
	web3["/home/debian/.ssh/authorized_keys"] += intrusiontest.PubKey(9, "deploy@ci") + "\n"
	if err := intrusiontest.Pass(ctx, st, "web-3", intrusiontest.NewMachine(web3), now); err != nil {
		t.Fatal(err)
	}
	if err := intrusiontest.Pass(ctx, st, "db-1", fresh(), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := intrusiontest.Validate(ctx, st, "db-1", now); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"<b>1 machine saine, 3 à valider</b>",
		"Références à valider sur 3 machines",
		"Compte root</td><td data-label=\"Pourquoi le regarder\" class=\"small\">root : shell /bin/bash, mot de passe verrouillé<div class=\"muted\">Si ce n&#39;est pas vous : verrouillez son mot de passe (passwd -l root) ; sudo et les clés SSH restent.</div></td><td data-label=\"Machines\" class=\"small\">web-1, web-2, web-3</td>",
		"Connexion SSH de debian depuis 203.0.113.10</td><td data-label=\"Pourquoi le regarder\" class=\"small\">connexion réussie vue dans le journal : vérifiez que c&#39;était vous<div class=\"muted\">Si ce n&#39;est pas vous : bloquez 203.0.113.10 (nft add table inet argonis &amp;&amp; nft add chain inet argonis bloque &#34;{ type filter hook prerouting priority -150 ; }&#34; &amp;&amp; nft add rule inet argonis bloque ip saddr 203.0.113.10 drop, ou ufw deny from 203.0.113.10 si ufw gère le pare-feu) et changez les clés de debian.</div></td><td data-label=\"Machines\" class=\"small\">web-1, web-2</td>",
		"Propre à web-3", intrusiontest.KeyFingerprint(intrusiontest.PubKey(9, "deploy@ci")),
		"Valider les références des 3 machines",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	if strings.Contains(body, "Propre à web-1") || strings.Count(body, "Compte root</td>") != 1 {
		t.Error("un élément partagé ne se relit qu'une fois")
	}
	if n := strings.Count(body, `hx-post="/intrusions/validate"`); n != 1 {
		t.Fatalf("%d boutons de validation, un seul attendu", n)
	}
	form := url.Values{}
	for _, n := range []string{"web-1", "web-2", "web-3"} {
		pend, _ := st.PendingBaseline(ctx, n)
		form.Add("node", n)
		form.Add("digest", store.PendingDigest(pend))
	}
	stale := url.Values{"node": form["node"], "digest": append(append([]string{}, form["digest"][:2]...), "périmée")}
	if w := post(t, h, "/intrusions/validate", stale, true); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "web-3") {
		t.Fatalf("liste changée : %d %s", w.Code, w.Body)
	}
	if nodes, _ := st.IntrusionNodes(ctx, store.WholeFleet); nodes[1].Validated {
		t.Fatal("rien ne doit être validé quand une liste a changé")
	}
	if w := post(t, h, "/intrusions/validate", form, true); w.Code >= 300 {
		t.Fatalf("validation : %d %s", w.Code, w.Body)
	}
	if _, body, _ = get(t, h, "GET", "/intrusions", nil); !strings.Contains(body, "Rien d'anormal sur 4 machines") || !strings.Contains(body, "<b>4 machines saines</b>") {
		t.Fatal("après validation, le parc doit être sain")
	}
}

// Après validation, un écart dit ce qui a changé (avant → après, paquet) et propose les deux
// suites ; « c'est moi » l'intègre à la référence : le passage suivant ne le signale plus.
func TestIntrusionsDeviationTwoPaths(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	day := time.Now().Add(-24 * time.Hour)
	if err := intrusiontest.Pass(ctx, st, "srv", intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), day); err != nil {
		t.Fatal(err)
	}
	if err := intrusiontest.Validate(ctx, st, "srv", day); err != nil {
		t.Fatal(err)
	}
	files := intrusiontest.FreshDebianFiles("debian", 1)
	files["/etc/sudoers"] += "debian ALL=(ALL) NOPASSWD: ALL\n"
	files["/root/.ssh/authorized_keys"] = intrusiontest.PubKey(7, "x@kali") + "\n"
	changed := intrusiontest.NewMachine(files)
	if err := intrusiontest.Pass(ctx, st, "srv", changed, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"Modifié : Fichier sudoers : /etc/sudoers",
		"livré par le paquet sudo, non modifié · 32 octets → fichier du paquet sudo, modifié depuis son installation · 63 octets · paquet sudo",
		"C&#39;est moi : l&#39;intégrer à la référence",
		"Ce n'est pas moi : que faire",
		"visudo -f /etc/sudoers",
		"Retirez la clé du fichier authorized_keys de root",
		"Je m'en occupe",
		"<span class=\"muted\">vérifier :</span> <code>ssh-keygen -lf /root/.ssh/authorized_keys</code>",
		"<details><summary>changer</summary>", `<option value="" selected disabled>choisir</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	// Un signal tient en quelques lignes : pas d'« avant : absent » pour un ajout, une seule
	// façon de dire « c'est moi » (le menu de suivi n'offre pas « risque accepté » à côté).
	for _, bad := range []string{"avant :", "absent →", `<option value="accepted">`, "Pour revenir en arrière"} {
		if strings.Contains(body, bad) {
			t.Errorf("page avec %q", bad)
		}
	}
	sigs, _ := st.IntrusionSignals(ctx, store.WholeFleet, "srv", false)
	var id int64
	for _, g := range sigs {
		if g.Key == "sudoers:/etc/sudoers" {
			id = g.ID
		}
	}
	if id == 0 {
		t.Fatalf("signal du sudoers absent : %+v", sigs)
	}
	form := url.Values{"id": {strconv.FormatInt(id, 10)}, "status": {"accepted"}, "note": {"c'est moi"}}
	if w := post(t, h, "/intrusions/triage", form, true); w.Code >= 300 {
		t.Fatalf("c'est moi : %d %s", w.Code, w.Body)
	}
	if err := intrusiontest.Pass(ctx, st, "srv", changed, time.Now()); err != nil {
		t.Fatal(err)
	}
	sigs, _ = st.IntrusionSignals(ctx, store.WholeFleet, "srv", false)
	for _, g := range sigs {
		if g.Key == "sudoers:/etc/sudoers" {
			t.Fatalf("accepté, l'écart ne doit plus être signalé : %+v", g)
		}
	}
	if len(sigs) == 0 {
		t.Fatal("la clé de root, non acceptée, reste signalée")
	}
}

// Une règle absolue n'a pas de bouton « c'est moi » : la justification est obligatoire.
func TestIntrusionsRuleHasNoOneClickAccept(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	rule := store.IntrusionObs{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"}
	sigs, err := st.RecordIntrusion(ctx, "srv", map[string]bool{"comptes": true}, []store.IntrusionObs{rule}, time.Now())
	if err != nil || len(sigs) != 1 {
		t.Fatal(sigs, err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if strings.Contains(body, "C&#39;est moi") || !strings.Contains(body, "dites pourquoi. L'élément entre") || !strings.Contains(body, `<option value="accepted">risque accepté</option>`) || !strings.Contains(body, "(obligatoire)\" required") {
		t.Fatal("règle absolue : pas d'acceptation d'un clic, justification exigée")
	}
	form := url.Values{"id": {strconv.FormatInt(sigs[0].ID, 10)}, "status": {"accepted"}, "note": {"c'est moi"}}
	if w := post(t, h, "/intrusions/triage", form, true); w.Code >= 300 {
		t.Fatalf("avec une note : %d", w.Code)
	}
	form.Set("note", "")
	form.Set("status", "false_positive")
	if w := post(t, h, "/intrusions/triage", form, true); w.Code != http.StatusBadRequest {
		t.Fatalf("sans note : %d", w.Code)
	}
}

// Sur un téléphone, chaque tableau de la page devient une liste de cartes : tous portent la
// classe stack, et chaque cellule son étiquette de colonne.
func TestIntrusionsTablesStackOnPhones(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	now := time.Now()
	for _, n := range []string{"web-1", "web-2"} {
		if err := intrusiontest.Pass(ctx, st, n, intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), now); err != nil {
			t.Fatal(err)
		}
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if n := strings.Count(body, "<table"); n == 0 || n != strings.Count(body, `<table class="stack">`) {
		t.Fatalf("%d tableaux, tous doivent porter stack", n)
	}
	if strings.Count(body, "<td>") != 0 || strings.Count(body, "<td ") != strings.Count(body, "<td data-label=") {
		t.Fatal("chaque cellule doit porter son étiquette de colonne")
	}
}

// Une machine non vérifiée n'est jamais dite « tout est d'origine », n'offre pas de valider
// une liste vide, et la relecture du parc la marque à côté de son nom.
func TestIntrusionsUnverifiedNotReassuring(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	now := time.Now()
	if _, err := st.RecordIntrusion(ctx, "vide", map[string]bool{"comptes": true}, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIntrusionRun(ctx, store.IntrusionRun{Node: "vide", StartedAt: now, FinishedAt: now, OK: true, Incomplete: true}); err != nil {
		t.Fatal(err)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if strings.Contains(body, "est d'origine") || strings.Contains(body, "Valider les 0") || !strings.Contains(body, "Rien à relire pour l'instant, dans ce qui a pu être lu.") {
		t.Fatal("machine non vérifiée sans élément : ni phrase rassurante, ni bouton")
	}
	web := intrusiontest.FreshDebian("debian", 1, "203.0.113.10")
	if err := intrusiontest.Pass(ctx, st, "web-1", web, now); err != nil {
		t.Fatal(err)
	}
	vm := intrusiontest.FreshDebianFiles("debian", 1)
	vm["/home/debian/.ssh/authorized_keys"] += intrusiontest.PubKey(9, "deploy@ci") + "\n"
	if err := intrusiontest.Pass(ctx, st, "vm-1", intrusiontest.NewMachine(vm), now); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIntrusionRun(ctx, store.IntrusionRun{
		Node: "vm-1", StartedAt: now, FinishedAt: now, OK: true,
		Unreadable: map[string]string{"connexions-ssh": "machine virtuelle : son journal ne se lit que de l'intérieur"},
	}); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{
		"vm-1 : non vérifiée, contrôle des connexions SSH impossible : machine virtuelle",
		`Propre à vm-1 <span class="chip-s t-moy">non vérifiée</span>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
}

// Un signal d'intrusion grave et ouvert prend le titre de l'Aperçu, avec un seul bouton ; les
// failles passent en dessous. Pris en main (en cours), il rend le titre et reste en bandeau.
func TestOverviewSaysIntrusion(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	_, body, _ := get(t, h, "GET", "/", nil)
	if strings.Contains(body, "d'intrusion à regarder") || strings.Contains(body, "Voir le signal") {
		t.Fatal("sans signal, pas de bandeau")
	}
	obs := []store.IntrusionObs{
		{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"},
		{Check: "comptes", Key: "shell:daemon", Kind: "rule", Severity: "moyenne", Title: "Compte de service daemon avec un shell"},
	}
	sigs, err := st.RecordIntrusion(ctx, "backup-1", map[string]bool{"comptes": true}, obs, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	for _, g := range sigs {
		if g.Key == "uid0:toor" {
			id = g.ID
		}
	}
	_, body, _ = get(t, h, "GET", "/", nil)
	for _, want := range []string{
		"<h1>Un second compte root (toor) sur backup-1</h1>",
		"Compte toor avec les droits de root (UID 0).</p>", // sans cible analysée, rien sur les failles
		`href="/intrusions#s-` + itoa(id) + `" data-magnet>Voir le signal`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("aperçu sans %q", want)
		}
	}
	if strings.Contains(body, "Aucune faille à corriger") || strings.Contains(body, "Rien à faire") || strings.Contains(body, "d'intrusion à regarder") {
		t.Error("le signal prend le titre, seul : ni verdict sur les failles en titre, ni bandeau qui le répète")
	}
	_, sc, _ := get(t, h, "GET", "/scene", nil)
	if !strings.Contains(sc, `"breach":1`) {
		t.Errorf("paysage en alerte attendu : %s", sc)
	}
	form := url.Values{"id": {itoa(id)}, "status": {"in_progress"}, "note": {"je regarde"}}
	if w := post(t, h, "/intrusions/triage", form, true); w.Code >= 300 {
		t.Fatalf("en cours : %d", w.Code)
	}
	_, body, _ = get(t, h, "GET", "/", nil)
	if strings.Contains(body, "Voir le signal") || !strings.Contains(body, "<b>backup-1</b> : 2 signaux d'intrusion à regarder, dont 1 grave.") {
		t.Fatal("pris en main, le signal rend le titre et reste en bandeau")
	}
	if i, j := strings.Index(body, "d'intrusion à regarder"), strings.Index(body, `class="section"`); j >= 0 && i > j {
		t.Fatal("le bandeau passe avant les gestes")
	}
}

func TestBreachTitle(t *testing.T) {
	for _, c := range []struct {
		g    store.IntrusionSignal
		want string
	}{
		{store.IntrusionSignal{Node: "srv1", Check: "cles-ssh", Key: "key:root:SHA256:abc", Change: "added"}, "Une clé SSH inconnue sur root de srv1"},
		{store.IntrusionSignal{Node: "infra-1", Check: "cles-ssh", Key: "key:root:SHA256:abc", Change: "added"}, "Une clé SSH inconnue sur root d'infra-1"},
		{store.IntrusionSignal{Node: "srv1", Check: "cles-ssh", Key: "illisible:/root/.ssh/authorized_keys2", Change: "rule", Severity: "haute"}, "Un fichier que le contrôle ne peut pas lire sur srv1"},
		{store.IntrusionSignal{Node: "srv1", Check: "comptes", Key: "user:bob", Change: "added"}, "Un nouveau compte bob sur srv1"},
		{store.IntrusionSignal{Node: "srv1", Check: "cron", Key: "cron:/etc/cron.d/x", Change: "added"}, "Une nouvelle tâche planifiée sur srv1"},
		{store.IntrusionSignal{Node: "srv1", Check: "cron", Key: "cron:/etc/cron.d/x", Change: "rule", Severity: "haute"}, "Un signal d'intrusion haute sur srv1"},
	} {
		if got := breachTitle(c.g); got != c.want {
			t.Errorf("%q, attendu %q", got, c.want)
		}
	}
}

// Ce que le contrôle ne voit pas est dit une fois, replié, honnêtement.
func TestIntrusionsLimitsSaidOnce(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	for _, n := range []string{"web-1", "web-2"} {
		if err := intrusiontest.Pass(ctx, st, n, intrusiontest.FreshDebian("debian", 1, "203.0.113.10"), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if n := strings.Count(body, "ce qu'il ne voit pas"); n != 1 {
		t.Fatalf("les limites sont dites %d fois", n)
	}
	i := strings.Index(body, `<details class="small card gap-top" id="limites">`)
	if i < 0 {
		t.Fatal("limites non repliées")
	}
	fold := body[i : i+strings.Index(body[i:], "</details>")]
	for _, want := range []string{"rootkit dans le noyau", "en mémoire", "conteneurs et des pods", "base des paquets"} {
		if !strings.Contains(fold, want) {
			t.Errorf("limites sans %q", want)
		}
	}
	if strings.Count(body, "rootkit") != 1 {
		t.Error("les limites débordent du pli")
	}
}

func TestLotsDone(t *testing.T) {
	lot := store.PendingLot{Entries: make([]store.BaselineEntry, 3)}
	one := store.PendingLot{Single: true, Entries: make([]store.BaselineEntry, 2)} // un port, deux clés : une ligne, un élément pour l'œil
	for _, c := range []struct {
		picked []store.PendingLot
		left   int
		want   string
	}{
		{[]store.PendingLot{lot, lot}, 4, "2 lots validés : 6 éléments ; 4 restent à regarder."},
		{[]store.PendingLot{lot}, 1, "1 lot validé : 3 éléments ; 1 reste à regarder."},
		{[]store.PendingLot{lot, one}, 0, "1 lot et 1 élément à part validés : 4 éléments ; la référence de srv-a est complète."},
		{[]store.PendingLot{one, one}, 2, "2 éléments validés ; 2 restent à regarder."},
	} {
		if got := lotsDone("srv-a", c.picked, c.left); got != c.want {
			t.Errorf("%q, attendu %q", got, c.want)
		}
	}
}

// La page se relit seule quand un passage se termine : /intrusions/etat change, la page porte
// l'état qu'elle affiche.
func TestIntrusionsStampFollowsRuns(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	rec(t, st, "infra.vm1", stateObs("a", "1"))
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	_, v1, _ := get(t, h, "GET", "/intrusions/etat", nil)
	if v1 == "" || !strings.Contains(body, `data-watch="/intrusions/etat" data-stamp="`+html.EscapeString(v1)+`"`) {
		t.Fatalf("état %q absent de la page", v1)
	}
	seedRun(t, st, "infra.vm1", store.IntrusionRun{OK: true})
	if _, v2, _ := get(t, h, "GET", "/intrusions/etat", nil); v2 == v1 {
		t.Fatal("un passage fini doit changer l'état")
	}
	if _, err := st.RecordIntrusion(ctx, "infra.vm1", map[string]bool{"comptes": true}, []store.IntrusionObs{
		{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor (UID 0)"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, v3, _ := get(t, h, "GET", "/intrusions/etat", nil)
	if _, v4, _ := get(t, h, "GET", "/intrusions/etat", nil); v3 != v4 {
		t.Fatal("sans changement, l'état reste le même (sinon la page se relirait sans cesse)")
	}
}

// Les remèdes d'une instance Incus se lancent depuis son hôte (incus exec … --) ; ceux de
// l'hôte, sur l'hôte. « Pour revenir en arrière » ne répète pas la première étape.
func TestIntrusionRemediesOnGuest(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	if err := st.SyncTargets(ctx, "hv-1.web1", []store.Target{{
		ID: "hv-1.web1/host", Kind: store.KindHost, Name: "web1", Source: "host:hv-1.web1",
		Deploy: &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "web1", InstanceType: "container"},
	}}, ""); err != nil {
		t.Fatal(err)
	}
	obs := []store.IntrusionObs{{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"}}
	for _, node := range []string{"hv-1.web1", "hv-1"} {
		if _, err := st.RecordIntrusion(ctx, node, map[string]bool{"comptes": true}, obs, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if !strings.Contains(body, "(incus exec web1 -- sh -c &#39;usermod -L -e 1 toor&#39;)") {
		t.Error("le remède de l'instance ne passe pas par incus exec")
	}
	if !strings.Contains(body, "(usermod -L -e 1 toor)") {
		t.Error("le remède de l'hôte se lance sur l'hôte")
	}
	if n := strings.Count(body, "usermod -L -e 1 toor"); n != 2 {
		t.Errorf("le remède est répété : %d fois", n)
	}
}

// Un contrôle indisponible de la même façon sur plusieurs machines (les ports de VM dont l'agent
// ne répond pas) se dit une fois, calmement, avec ce qui le permettrait ; seul, il se dit sous
// sa machine, avec les mots de ce contrôle (pas ceux d'un journal).
func TestIntrusionsUnavailableSaidOnce(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	why := "ports lus dans la machine virtuelle par son agent Incus, qui ne répond pas"
	for _, n := range []string{"hv-1.k3s-1", "hv-1.k3s-2", "hv-1.k3s-3"} {
		rec(t, st, n, stateObs("a", "1"))
		pend, _ := st.PendingBaseline(ctx, n)
		_ = st.ValidateIntrusionBaseline(ctx, n, store.PendingDigest(pend), tI)
		if err := st.SaveIntrusionRun(ctx, store.IntrusionRun{
			Node: n, StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour), OK: true,
			Unavailable: map[string]string{"ports": why},
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if n := strings.Count(body, why); n != 1 {
		t.Errorf("motif dit %d fois, une seule attendue", n)
	}
	for _, want := range []string{"Contrôle des ports en écoute indisponible sur 3 machines (hv-1.k3s-1, hv-1.k3s-2 et hv-1.k3s-3)"} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	for _, bad := range []string{"ports en écoute ne sont pas suivies", "n&#39;en garde aucun journal", "non vérifiée", "Contrôle des ports en écoute impossible"} {
		if strings.Contains(body, bad) {
			t.Errorf("page avec %q", bad)
		}
	}
	// Une seule machine : sous elle, avec les mots du contrôle.
	st2, h2 := intrusionServer(t)
	rec(t, st2, "hv-1.k3s-1", stateObs("a", "1"))
	if err := st2.SaveIntrusionRun(ctx, store.IntrusionRun{
		Node: "hv-1.k3s-1", StartedAt: time.Now().Add(-time.Hour), FinishedAt: time.Now().Add(-time.Hour), OK: true,
		Unavailable: map[string]string{"ports": why},
	}); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h2, "GET", "/intrusions", nil)
	if !strings.Contains(body, "Contrôle des ports en écoute indisponible ici : "+why) || strings.Contains(body, "n&#39;en garde aucun journal") {
		t.Errorf("une machine : %s", body)
	}
}

// Argonis lit un cluster depuis un pod (chart) : ses nœuds ne sont pas contrôlés, faute
// d'accès à leurs fichiers. Une ligne calme par cluster le dit, avec la façon de les contrôler ;
// un nœud contrôlé par ailleurs (VM lue depuis son hôte Incus) n'y figure pas.
func TestIntrusionsClusterNodesFromPod(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.JoinNode(ctx, secret, "chart-banc", "clé", "v0.20.0"); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceKubeCoverage(ctx, "chart-banc", &report.KubeCluster{Cluster: "banc", Nodes: []string{"k3s-1", "k3s-2", "k3s-3"}}); err != nil {
		t.Fatal(err)
	}
	rec(t, st, "hv-1.k3s-1", stateObs("a", "1"))
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	want := "Cluster banc : les nœuds k3s-2 et k3s-3 ne sont pas contrôlés"
	if !strings.Contains(body, want) || !strings.Contains(body, "depuis un pod") || strings.Contains(body, "k3s-1 et") {
		t.Errorf("page sans %q : %s", want, body)
	}
	if strings.Count(body, "Cluster banc :") != 1 {
		t.Error("une ligne par cluster")
	}
}

// Un port à relire et un port apparu nomment le programme qui les écoute, et « si ce n'est pas
// vous » dit comment l'arrêter.
func TestIntrusionsPortProgram(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	ssh := stateObs("tcp:0.0.0.0:22", "tcp:0.0.0.0:22")
	ssh.Program = "sshd, unité ssh.service, paquet openssh-server"
	rec(t, st, "srv1", ssh)
	seedRun(t, st, "srv1", store.IntrusionRun{OK: true})
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	if !strings.Contains(body, "Programme : sshd, unité ssh.service, paquet openssh-server") ||
		!strings.Contains(body, "arrêtez sshd et désactivez son unité (systemctl disable --now ssh.service)") {
		t.Fatalf("élément à relire sans son programme : %s", body)
	}
	pend, _ := st.PendingBaseline(ctx, "srv1")
	if err := st.ValidateIntrusionBaseline(ctx, "srv1", store.PendingDigest(pend), tI); err != nil {
		t.Fatal(err)
	}
	nc := stateObs("tcp:0.0.0.0:4444", "tcp:0.0.0.0:4444")
	nc.Program = "nc, exécutable hors paquet : /tmp/.x/nc"
	if _, err := st.RecordIntrusion(ctx, "srv1", map[string]bool{"ports": false}, []store.IntrusionObs{ssh, nc}, tI.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	_, body, _ = get(t, h, "GET", "/intrusions", nil)
	if !strings.Contains(body, " · programme nc, exécutable hors paquet : /tmp/.x/nc") || !strings.Contains(body, "Arrêtez nc (") {
		t.Fatalf("port apparu sans son programme : %s", body)
	}
}

// Issue 46 : acceptée avec sa justification, une règle quitte la liste et le badge de l'onglet ;
// elle se retrouve sous « acceptés », avec de quoi la retirer.
func TestIntrusionsAcceptedRuleLeavesBadge(t *testing.T) {
	st, h := intrusionServer(t)
	ctx := context.Background()
	rule := store.IntrusionObs{Check: "comptes", Key: "uid0:toor", Kind: "rule", Severity: "critique", Title: "Compte toor avec les droits de root (UID 0)"}
	sigs, err := st.RecordIntrusion(ctx, "srv", map[string]bool{"comptes": true}, []store.IntrusionObs{rule}, time.Now())
	if err != nil || len(sigs) != 1 {
		t.Fatal(sigs, err)
	}
	if _, body, _ := get(t, h, "GET", "/scene", nil); !strings.Contains(body, `"intrusions":1`) {
		t.Fatalf("badge avant : %s", body)
	}
	form := url.Values{"id": {strconv.FormatInt(sigs[0].ID, 10)}, "status": {"accepted"}, "note": {"compte de secours"}}
	if w := post(t, h, "/intrusions/triage", form, true); w.Code >= 300 {
		t.Fatalf("accepter : %d", w.Code)
	}
	if _, body, _ := get(t, h, "GET", "/scene", nil); !strings.Contains(body, `"intrusions":0`) {
		t.Fatalf("badge après : %s", body)
	}
	_, body, _ := get(t, h, "GET", "/intrusions", nil)
	for _, want := range []string{"1 élément accepté", "compte de secours", "Retirer de la référence"} {
		if !strings.Contains(body, want) {
			t.Errorf("page sans %q", want)
		}
	}
	if strings.Contains(body, `t-crit">critique`) {
		t.Error("une règle acceptée ne garde pas sa pastille de gravité")
	}
}
