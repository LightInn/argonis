package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/config"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
)

func TestRepoPickerChecksTokenRepos(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	load := func() string { v, _ := settings.Load(ctx, st); return v["connectors.repos"] }

	// Une lecture des PR sans aucun dépôt ne se dit pas : rien n'est encore branché.
	_ = st.SetMeta(ctx, store.MetaPRSyncedAt, time.Now().UTC().Format(time.RFC3339))
	// Sans liste : un bouton la demande au collecteur, et le panneau attend sa réponse.
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if strings.Contains(b, "PR lues") {
		t.Error("« PR lues » affiché sans aucun dépôt")
	}
	if !strings.Contains(b, "Lister les dépôts du jeton") {
		t.Fatal("bouton de lecture des dépôts absent")
	}
	w := post(t, h, "/parametres/liste/catalog", url.Values{"key": {"connectors.repos"}}, true)
	if !st.RepoCatalog(ctx).Pending || !strings.Contains(w.Body.String(), "Lecture de vos dépôts avec le jeton") || !strings.Contains(w.Body.String(), `hx-trigger="every 3s"`) {
		t.Fatalf("demande : %s", w.Body.String())
	}

	if err := st.SetRepoCatalog(ctx, store.RepoCatalog{Repos: []store.CatalogRepo{{FullName: "o/infra", Branch: "main", Private: true}, {FullName: "o/site", Branch: "prod"}}}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.TakeMeta(ctx, store.MetaRepoCatalogReq)
	_, b, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `name="repo" value="o/infra"`) || !strings.Contains(b, "privé") || !strings.Contains(b, `placeholder="o/infra"`) {
		t.Fatal("les dépôts du jeton doivent être proposés à cocher, et servir d'exemple")
	}

	if strings.Contains(b, `data-filter="#repo-checks"`) {
		t.Error("pas de filtre pour deux dépôts")
	}
	w = post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/infra"}}, true)
	if load() != "infra=https://github.com/o/infra.git@main" || !strings.Contains(w.Body.String(), "Sélection enregistrée") {
		t.Fatalf("sélection : %q %s", load(), w.Body.String())
	}
	if req, _ := st.Meta(ctx, store.MetaConnTest); req == "" {
		t.Error("une sélection doit faire vérifier les dépôts avec le jeton")
	}
	if !strings.Contains(w.Body.String(), `name="repo" value="o/infra" checked`) {
		t.Error("le dépôt choisi doit rester coché")
	}
	// Un dépôt coché n'est pas redit en ligne « nom=adresse@branche » sous les cases ; sa
	// vérification se lit à l'étape « Vérifier ».
	if strings.Contains(w.Body.String(), "<code>infra=https://github.com/o/infra.git@main</code>") || strings.Contains(w.Body.String(), "Aucun élément pour l&#39;instant") {
		t.Errorf("dépôt coché listé deux fois:\n%s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "PR lues") {
		t.Error("avec un dépôt, la dernière lecture des PR se dit")
	}
	if !strings.Contains(w.Body.String(), "test en cours…") {
		t.Error("la vérification en cours doit se voir")
	}
	if !strings.Contains(w.Body.String(), "nom=/chemin (dossier local)") {
		t.Error("chaque liste garde une phrase d'aide")
	}
	if w = post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/infra"}}, true); !strings.Contains(w.Body.String(), "Rien à enregistrer") {
		t.Error("même sélection : rien à enregistrer")
	}

	// Le résultat de la vérification s'affiche à côté du dépôt, avec les droits qui manquent.
	_, _ = st.TakeMeta(ctx, store.MetaConnTest)
	if err := st.SetMeta(ctx, store.MetaConnTestRes, `{"repos":[{"name":"infra","ok":false,"message":"le jeton lit o/infra mais n'a pas « Pull requests : Read-only »","missing":["Pull requests : Read-only"]}]}`); err != nil {
		t.Fatal(err)
	}
	_, b, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `err-text">le jeton lit o/infra mais n&#39;a pas « Pull requests : Read-only »`) {
		t.Error("le droit manquant doit apparaître sous le dépôt")
	}

	// Décocher retire le dépôt.
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/site"}}, true)
	if load() != "site=https://github.com/o/site.git@prod" {
		t.Fatalf("décoché : %q", load())
	}
}

func TestListInputIsCheckedWhileTyping(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	w := post(t, h, "/parametres/liste/check", url.Values{"key": {"connectors.repos"}, "value": {"o/infra"}}, true)
	if !strings.Contains(w.Body.String(), "ok-text") || !strings.Contains(w.Body.String(), "infra=https://github.com/o/infra.git") {
		t.Errorf("forme courte : %s", w.Body.String())
	}
	w = post(t, h, "/parametres/liste/check", url.Values{"key": {"origin.own_images"}, "value": {"https://harbor.x/p/app:1"}}, true)
	if !strings.Contains(w.Body.String(), "err-text") || !strings.Contains(w.Body.String(), "harbor.x/p/*") {
		t.Errorf("motif d'image : %s", w.Body.String())
	}
	if w = post(t, h, "/parametres/liste/check", url.Values{"key": {"watch.feeds"}, "value": {""}}, true); strings.TrimSpace(w.Body.String()) != "" {
		t.Errorf("rien saisi : %q", w.Body.String())
	}
	if v, _ := settings.Load(context.Background(), st); len(v) != 0 {
		t.Errorf("vérifier n'enregistre rien : %v", v)
	}
}

func TestOwnImagePrefixesAreOffered(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	if err := st.SyncTargets(ctx, "srv", []store.Target{{ID: "x", Kind: "container", Name: "api", Image: "harbor.x/calebasse/api:1.2"}}, ""); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=scan", nil)
	if !strings.Contains(b, `value="harbor.x/calebasse/*"`) || !strings.Contains(b, `placeholder="harbor.x/calebasse/*"`) {
		t.Fatal("le registre vu doit être proposé")
	}
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"origin.own_images"}, "origin.own_images": {"harbor.x/calebasse/*"}}, true)
	v, _ := settings.Load(ctx, st)
	if v["origin.own_images"] != "harbor.x/calebasse/*" {
		t.Fatalf("%v", v)
	}
	if _, b, _ = get(t, h, "GET", "/parametres?tab=scan", nil); strings.Contains(b, `type="checkbox" name="origin.own_images" value="harbor.x/calebasse/*"`) {
		t.Error("un préfixe déjà ajouté ne se propose plus")
	}
}

func TestAmbiguousDeclarationsAskForATarget(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.ReplacePackages(ctx, "image:r", []store.Pkg{{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}}, ""))
	must(st.SyncTargets(ctx, "srv", []store.Target{{ID: "n/container:redis", Kind: "container", Name: "redis", Image: "redis:7-alpine", Source: "image:r"}}, ""))
	must(st.UpsertVuln(ctx, store.Vuln{ID: "DEBIAN-1", Severity: "HIGH", Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.1"}, []store.PkgVuln{{VulnID: "DEBIAN-1", Fixed: "3.0.2"}}))
	must(st.ReplaceBumps(ctx, "a", []store.Bump{{ID: "a1", Scope: "a", Repo: "a", File: "x/redis.yaml", Line: 3, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(st.ReplaceBumps(ctx, "b", []store.Bump{{ID: "b1", Scope: "b", Repo: "b", File: "y/redis.yaml", Line: 9, Kind: "image", Name: "redis", Current: "7-alpine", Latest: "8-alpine"}}))
	must(st.SetMeta(ctx, store.MetaRepoCount, "2"))
	srv, err := New(st, "", "0.9.0")
	must(err)
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, "À rattacher") || !strings.Contains(b, `<option value="a:x/redis.yaml=redis">srv / redis</option>`) {
		t.Fatal("la déclaration ambiguë doit proposer ses cibles")
	}
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repo_map"}, "connectors.repo_map": {"a:x/redis.yaml=redis", ""}}, true)
	v, _ := settings.Load(ctx, st)
	if v["connectors.repo_map"] != "a:x/redis.yaml=redis" {
		t.Fatalf("%v", v)
	}
}

func TestLongRepoCatalogHasAFilter(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	cat := store.RepoCatalog{}
	for i := range 31 {
		cat.Repos = append(cat.Repos, store.CatalogRepo{FullName: "o/r" + strconv.Itoa(i), Branch: "main"})
	}
	if err := st.SetRepoCatalog(ctx, cat); err != nil {
		t.Fatal(err)
	}
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := get(t, srv.Handler(), "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `data-filter="#repo-checks"`) || !strings.Contains(b, "Filtrer les 31 dépôts") || strings.Contains(b, "<script>") {
		t.Fatal("un long catalogue doit avoir un filtre, sans script en ligne")
	}
}

func TestSettingsFormShowsEveryErrorOnItsField(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	w := post(t, h, "/parametres", url.Values{"group": {"scan"}, "scan.interval": {"abc"}, "scan.match_interval": {"-5m"}, "intrusion.hour": {"99"}}, true)
	b := w.Body.String()
	for _, want := range []string{"3 réglages à corriger", `id="err-scan.interval"`, `id="err-scan.match_interval"`, `id="err-intrusion.hour"`, `aria-invalid="true"`, `value="abc"`, "heure entre 0 et 23"} {
		if !strings.Contains(b, want) {
			t.Errorf("absent : %s", want)
		}
	}
	if v, _ := settings.Load(context.Background(), st); len(v) != 0 {
		t.Errorf("rien ne doit être enregistré : %v", v)
	}
	// Adresse du dashboard : une URL http(s), sinon refusée sous le champ.
	w = post(t, h, "/parametres", url.Values{"group": {"alerts"}, "alerts.dashboard_url": {"pas une url <script>"}}, true)
	if b = w.Body.String(); !strings.Contains(b, `id="err-alerts.dashboard_url"`) || !strings.Contains(b, "adresse http(s) attendue") || strings.Contains(b, "<script>") {
		t.Errorf("adresse du dashboard : %s", b)
	}
}

func TestTestAlertNeedsADestination(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=alerts", nil)
	if !strings.Contains(b, `disabled title="Ajoutez d'abord une destination"`) {
		t.Error("sans destination, le bouton d'essai est désactivé")
	}
	w := post(t, h, "/parametres/destinations/test", url.Values{}, true)
	if !strings.Contains(w.Body.String(), "Aucune destination") {
		t.Errorf("%s", w.Body.String())
	}
	if req, _ := st.Meta(context.Background(), store.MetaNotifyTest); req != "" {
		t.Error("aucun essai ne doit être demandé")
	}
	post(t, h, "/parametres/destinations/add", url.Values{"url": {"https://ntfy.sh/argonis-essai"}}, true)
	w = post(t, h, "/parametres/destinations/test", url.Values{}, true)
	if !strings.Contains(w.Body.String(), "Message d&#39;essai demandé") {
		t.Errorf("%s", w.Body.String())
	}
}

func TestEmptyVersionsPagePointsToSettings(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	_, b, _ := get(t, srv.Handler(), "GET", "/bumps", nil)
	if strings.Contains(b, "ARGONIS_BUMP_REPOS") || (strings.Contains(b, "Aucune mise à jour disponible") && !strings.Contains(b, `href="/parametres?tab=connectors#conn-depots"`)) {
		t.Error("la page Versions doit renvoyer aux réglages, pas à collector.env")
	}
}

func TestReportCanBeSentNow(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=alerts", nil)
	for _, want := range []string{"Envoyer le rapport maintenant", `name="alerts.report"`, `<option value="lundi"`, `placeholder="https://ntfy.sh/mon-sujet"`, "Aucune adresse enregistrée"} {
		if !strings.Contains(b, want) {
			t.Errorf("manque %q", want)
		}
	}
	if w := post(t, h, "/parametres/destinations/report", url.Values{}, false); w.Code != http.StatusForbidden {
		t.Errorf("sans htmx : %d", w.Code)
	}
	// Sans aucune destination : bouton désactivé, demande refusée.
	if !strings.Contains(b, `disabled title="Ajoutez d'abord une destination">Envoyer le rapport maintenant`) {
		t.Error("sans destination, le bouton du rapport est désactivé")
	}
	if w := post(t, h, "/parametres/destinations/report", url.Values{}, true); !strings.Contains(w.Body.String(), "Aucune destination") {
		t.Errorf("%s", w.Body.String())
	}
	if req, _ := st.Meta(context.Background(), store.MetaReportRequest); req != "" {
		t.Error("aucun rapport ne doit être demandé")
	}
	// La destination dédiée suffit, sans destination d'alerte.
	if _, err := settings.Save(context.Background(), st, config.Config{}, settings.Change{Set: map[string]string{"alerts.report_webhook": "https://ntfy.sh/rapport"}}); err != nil {
		t.Fatal(err)
	}
	if _, b, _ = get(t, h, "GET", "/parametres?tab=alerts", nil); strings.Contains(b, `disabled title="Ajoutez d'abord une destination">Envoyer le rapport`) {
		t.Error("avec une destination dédiée, le bouton du rapport est actif")
	}
	w := post(t, h, "/parametres/destinations/report", url.Values{}, true)
	if !strings.Contains(w.Body.String(), "Rapport demandé") || !strings.Contains(w.Body.String(), "envoi en cours…") {
		t.Errorf("%s", w.Body.String())
	}
	if req, _ := st.Meta(context.Background(), store.MetaReportRequest); req == "" {
		t.Error("rapport non demandé")
	}
	_ = st.SetMeta(context.Background(), store.MetaReportRequest, "")
	_ = st.SetMeta(context.Background(), store.MetaReportResult, time.Now().UTC().Format(time.RFC3339)+"|échec : aucune destination")
	_, b, _ = get(t, h, "GET", "/parametres?tab=alerts", nil)
	if !strings.Contains(b, "Dernier rapport") || !strings.Contains(b, "échec : aucune destination") {
		t.Error("le résultat du dernier envoi doit être affiché")
	}
}

// Un dépôt GitLab privé se connecte sans documentation : les droits et le lien de création du
// jeton sont sur la page, la case cochée écrit l'adresse de clonage de la forge.
func TestForgeRepoCanBeConnected(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	for _, want := range []string{"personal-access-tokens/new?name=Argonis", "« Contents » et « Pull requests » en Read-only", "read_api et read_repository", "Choisissez le type et l'adresse"} {
		if !strings.Contains(b, want) {
			t.Errorf("manque %q", want)
		}
	}
	// Les droits d'un jeton sont dits une fois, sous son champ.
	if n := strings.Count(b, "Read-only"); n != 1 {
		t.Errorf("droits du jeton GitHub dits %d fois", n)
	}
	w := post(t, h, "/parametres", url.Values{"group": {"connectors"}, "connectors.forge": {"gitlab"}, "connectors.forge_url": {"https://gitlab.exemple.fr/"}}, true)
	if !strings.Contains(w.Body.String(), `href="https://gitlab.exemple.fr/-/user_settings/personal_access_tokens?name=Argonis&amp;scopes=read_api,read_repository"`) ||
		!strings.Contains(w.Body.String(), "nom et droits pré-remplis") {
		t.Fatalf("lien de création du jeton GitLab : %s", w.Body.String())
	}
	if w := post(t, h, "/parametres", url.Values{"group": {"connectors"}, "connectors.forge_url": {"https://oauth2:glpat@gitlab.exemple.fr"}}, true); !strings.Contains(w.Body.String(), "pas de jeton dans l&#39;adresse") {
		t.Errorf("jeton dans l'adresse : %s", w.Body.String())
	}

	if err := st.SetRepoCatalog(ctx, store.RepoCatalog{Repos: []store.CatalogRepo{
		{FullName: "infra/sous/k8s", Branch: "main", Private: true, URL: "https://gitlab.exemple.fr/infra/sous/k8s.git", Forge: "GitLab gitlab.exemple.fr"},
	}}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.TakeMeta(ctx, store.MetaRepoCatalogReq)
	_, b, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `value="gitlab.exemple.fr/infra/sous/k8s"`) || !strings.Contains(b, "GitLab gitlab.exemple.fr") {
		t.Fatal("la case du dépôt GitLab manque")
	}
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"gitlab.exemple.fr/infra/sous/k8s"}}, true)
	v, _ := settings.Load(ctx, st)
	if v["connectors.repos"] != "k8s=https://gitlab.exemple.fr/infra/sous/k8s.git@main" {
		t.Fatalf("ligne écrite : %q", v["connectors.repos"])
	}
	_, b, _ = get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `value="gitlab.exemple.fr/infra/sous/k8s" checked`) {
		t.Error("la case reste cochée")
	}
}

// « Retirer » sous « Autres dépôts » retire la ligne montrée, même quand un dépôt coché plus
// haut la précède dans la liste enregistrée (relecture de 4bedd1a : l'index était celui de la
// liste filtrée).
func TestOtherRepoDropKeepsPickedOne(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if err := st.SetRepoCatalog(ctx, store.RepoCatalog{Repos: []store.CatalogRepo{{FullName: "o/infra", Branch: "main"}}}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.TakeMeta(ctx, store.MetaRepoCatalogReq)
	post(t, h, "/parametres/liste/pick", url.Values{"key": {"connectors.repos"}, "repo": {"o/infra"}}, true)
	post(t, h, "/parametres/liste/add", url.Values{"key": {"connectors.repos"}, "value": {"local=/srv/local"}}, true)
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, `<input type="hidden" name="index" value="1"><button class="btn secondary btn-small" aria-label="Retirer local=/srv/local"`) {
		t.Fatalf("« Retirer local » doit viser la deuxième ligne enregistrée:\n%s", b)
	}
	if strings.Contains(b, `placeholder="o/infra"`) {
		t.Error("« Autres dépôts » propose en exemple un dépôt qui se coche plus haut")
	}
	post(t, h, "/parametres/liste/drop", url.Values{"key": {"connectors.repos"}, "index": {"1"}}, true)
	if v, _ := settings.Load(ctx, st); v["connectors.repos"] != "infra=https://github.com/o/infra.git@main" {
		t.Fatalf("après « Retirer local » : %q", v["connectors.repos"])
	}
}

// Une organisation Forgejo (ou un groupe GitLab) se suit entière d'un clic, comme
// github:organisation/* : ses dépôts sont alors cochés « via » le groupe (plan du tour 7).
func TestForgeOrgCanBeFollowed(t *testing.T) {
	ctx := context.Background()
	st := seed(t)
	srv, err := New(st, "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if err := st.SetRepoCatalog(ctx, store.RepoCatalog{Repos: []store.CatalogRepo{
		{FullName: "infra/deploy", Branch: "main", Private: true, URL: "https://forge.exemple.fr/infra/deploy.git", Forge: "Forgejo forge.exemple.fr"},
		{FullName: "infra/site", Branch: "main", URL: "https://forge.exemple.fr/infra/site.git", Forge: "Forgejo forge.exemple.fr"},
	}}); err != nil {
		t.Fatal(err)
	}
	_, _ = st.TakeMeta(ctx, store.MetaRepoCatalogReq)
	_, b, _ := get(t, h, "GET", "/parametres?tab=connectors", nil)
	if !strings.Contains(b, "<code>forgejo:infra/*</code> <span class=\"muted small\">2 dépôts du jeton · Forgejo forge.exemple.fr</span>") || !strings.Contains(b, `<input type="hidden" name="value" value="forgejo:infra/*">`) {
		t.Fatalf("organisation à suivre entière :\n%s", b)
	}
	// L'aide d'« Autres dépôts » cite les trois forges.
	if !strings.Contains(b, "github:organisation/*, gitlab:groupe/* ou forgejo:organisation/*") {
		t.Error("l'aide d'« Autres dépôts » ne cite pas GitLab et Forgejo")
	}
	w := post(t, h, "/parametres/liste/add", url.Values{"key": {"connectors.repos"}, "value": {"forgejo:infra/*"}}, true)
	if v, _ := settings.Load(ctx, st); v["connectors.repos"] != "forgejo:infra/*" {
		t.Fatalf("ligne écrite : %q", v["connectors.repos"])
	}
	if body := w.Body.String(); !strings.Contains(body, "via forgejo:infra/*") || strings.Contains(body, "Suivre toute l&#39;organisation") {
		t.Errorf("après l'ajout, ses dépôts sont couverts et le bouton part :\n%s", body)
	}
}
