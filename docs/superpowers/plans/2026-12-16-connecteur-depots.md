# Connecteur de dépôts et PR Renovate : plan d'implémentation

> **Pour l'exécutant :** exécuter avec superpowers:executing-plans, tâche par tâche, en TDD (test écrit et vu échouer avant le code). Cases `- [ ]` pour le suivi.

**Objectif :** déclarer des dépôts GitHub depuis les réglages, connaître les PR Renovate ouvertes ou récemment fusionnées, et les rattacher aux actions (au lieu de « kubectl rollout restart »).

**Architecture :** un petit client GitHub (`internal/github`) ; un `Bumper` rechargeable qui, en plus de cloner et analyser, synchronise les PR dans une table `repo_prs` ; `store.actionLinks` rattache dépendances déclarées, cibles et PR ; les étapes d'action (`actions_deploy.go`) disent « fusionner la PR #N ». Le collecteur (root) écrit, le web lit.

**Stack :** Go, SQLite (`internal/store`), `gopkg.in/yaml.v3` (déjà utilisé), `httptest` pour GitHub. Aucune dépendance nouvelle.

**Spec :** `docs/superpowers/specs/2026-12-16-connecteur-depots-design.md` (section « Décisions de l'utilisateur » comprise).

## Contraintes globales

- Code, commentaires, interface et docs en **français**. `gofmt -l .` vide ; `go vet ./...` propre ; `make test` (seul `internal/inventory TestAnnotateGo` échoue déjà sur `main` avec Go 1.27.5).
- Go : `export PATH=/opt/homebrew/bin:$PATH`. Filtrer le bruit : `grep -v "^go: \|warning\|go-m1cpu\|cpu.go\|^#"`.
- **Jamais de secret dehors** : le jeton ne sort ni en HTML, ni en API, ni en MCP, ni en journal, ni en message d'erreur (test dédié).
- Réglages : une entrée dans `settings.Fields`, prise en compte dans `Effective` et `valueOf` ; le collecteur relit avant chaque tour (`reloader` dans `cmd/argonis/main.go`). L'API et le MCP desktop lisent et écrivent les réglages **génériquement** : aucun changement Rust.
- API : champs **additifs** seulement, documentés dans `docs/api.md`. Dashboard : CSP stricte, POST avec `HX-Request`, structs de page avec `Tab` et `Version`.
- Pas de ligne d'attribution dans les commits. Ne commiter que ses fichiers ; le dépôt principal `/Users/brevallefloch/Desktop/repos/argonis` n'est pas à toucher : travailler dans le worktree `/Users/brevallefloch/Desktop/repos/argonis-connecteurs` (branche `feat/connecteur-depots`).
- Aucun push ni PR sans l'accord de l'utilisateur.

## Review Focus

- Un jeton jamais présent dans une sortie (API réglages, page Réglages, résultat du test, erreurs, journaux).
- Un rattachement jamais deviné : fichier, ancienne valeur et nom doivent concorder ; sinon la PR reste libre, l'action sans PR.
- GitHub en échec (401, 404, limite de débit, réseau coupé) : l'ancien état reste affiché, rien n'est effacé, un message nomme la cause.
- PR fusionnée entre deux cycles : gardée 48 h, pas de proposition de PR en double ; PR fermée sans fusion : disparue.
- Plusieurs PR sur une dépendance, PR de groupe sur plusieurs fichiers, PR brouillon, PR en conflit ou en échec de CI : dites, pas masquées.
- Image partagée (postgres, redis, nginx) déclarée dans plusieurs fichiers ou clusters : jamais la PR d'un autre cluster présentée comme la bonne.
- Boucle du collecteur jamais bloquée par GitHub ; deux synchronisations jamais superposées ; budget de requêtes borné (une requête de liste par dépôt et par cycle).

---

### Tâche 1 : réglages du connecteur

**Fichiers :** `internal/config/config.go`, `internal/settings/settings.go` (+`settings_test.go`).

**Interfaces — produit :** champs de config `GitHubReadToken string` (`ARGONIS_GITHUB_READ_TOKEN`), `PRInterval time.Duration` (`ARGONIS_PR_INTERVAL`, défaut 1h, `off`, minimum 5 min), `RepoMap string` (`ARGONIS_REPO_MAP`) ; `BumpRepos` existant. Clés de réglage : `connectors.github_token` (Secret), `connectors.repos` (List), `connectors.repo_map` (List), `connectors.pr_interval` (Text).

- [ ] **Test (settings_test.go)** : `TestConnectorSettings` — `Effective` avec `connectors.repos` = `infra=https://github.com/rhyzom-io/infra.git@main\nfluxcd=https://github.com/rhyzom-io/fluxcd-calebasse.git` donne `BumpRepos` à deux entrées (séparées par `\n`, déjà acceptées par `ParseBumpRepos`) ; un réglage remplace la variable d'environnement. `TestConnectorSecretsNeverLeak` — `View(...)` et la sérialisation des champs ne contiennent jamais la valeur du jeton ; `connectors.pr_interval` = `2s` est refusé (minimum 5 min), `off` accepté ; `connectors.repos` avec une ligne invalide (`nom` sans URL, `github:` sans organisation) est refusé avec le numéro de ligne.
- [ ] **Code** : les quatre entrées de `Fields` (groupe `GroupConnectors`, textes d'aide en français : jeton « lecture seule : contenus et pull requests », forme des lignes `nom=url@branche` ou `github:org/*`, forme de `repo_map` `dépôt:préfixe=motif-de-cible`), `Validate` par clé, `Effective`, `valueOf`.
- [ ] **Commit** : « Réglages du connecteur de dépôts (dépôts, jeton en lecture, rattachement, intervalle des PR) ».

### Tâche 2 : client GitHub

**Fichiers :** créer `internal/github/github.go`, `internal/github/github_test.go`.

**Interfaces — produit :**
```go
type Client struct{ Base, Token string; HTTP *http.Client } // Base vide : https://api.github.com
type PR struct {
    Number int; Title, URL, Branch, Author string
    Draft, Merged bool; Conflict bool       // Conflict : mergeable == CONFLICTING
    CI string                               // "success", "failure", "pending" ou ""
    UpdatedAt, MergedAt time.Time
}
type FileChange struct{ PR int; File, Patch string }
func (c *Client) OrgRepos(ctx context.Context, org string) ([]string, error)       // non archivés, "org/nom"
func (c *Client) PRs(ctx context.Context, owner, repo string) ([]PR, error)        // ouvertes + fusionnées depuis 48 h, GraphQL, une requête
func (c *Client) PRFiles(ctx context.Context, owner, repo string, n int) ([]FileChange, error) // REST /pulls/{n}/files
func (c *Client) Check(ctx context.Context, owner, repo string) (string, error)    // « OK : login » ou erreur lisible
```
Erreurs typées `*APIError{Status int; Message string; RateLimited bool; Reset time.Time}` ; jamais le jeton dans `Error()`.

- [ ] **Tests (httptest)** : `TestPRsParsesOpenAndRecentlyMerged` (réponse GraphQL réelle simplifiée : ouverte, brouillon, conflit, CI en échec, fusionnée depuis 1 h gardée, fusionnée depuis 3 jours écartée) ; `TestPRFilesPagination` (2 pages) ; `TestOrgReposSkipsArchived` ; `TestRateLimitedError` (403 + `X-RateLimit-Remaining: 0` → `RateLimited` et `Reset`) ; `TestUnauthorizedMessage` (401 → message « jeton refusé ») ; `TestTokenNotInError` (le jeton n'apparaît ni dans `Error()` ni dans l'URL demandée ; il passe par l'en-tête `Authorization`).
- [ ] **Code** : requêtes avec `Authorization: Bearer`, `User-Agent: argonis`, délai de 20 s ; GraphQL `repository(owner,name){ pullRequests(states:[OPEN,MERGED], first:100, orderBy:{field:UPDATED_AT,direction:DESC}) { nodes{ number title url headRefName isDraft merged mergedAt updatedAt mergeable author{login} commits(last:1){nodes{commit{statusCheckRollup{state}}}} } } }` ; filtrer côté Go les fusionnées de plus de 48 h.
- [ ] **Commit** : « Client GitHub : dépôts d'une organisation, PR et fichiers de PR ».

### Tâche 3 : extraction des tags d'image des `values` Helm

**Fichiers :** `internal/bump/extract.go`, `internal/bump/bump_test.go`.

**Interfaces — produit :** `Dep` gagne `Owner string` (nom de l'objet : HelmRelease, Deployment…) et `Namespace string`, renseignés pour tous les `Dep` YAML.

- [ ] **Test** : `TestExtractHelmValuesImageTag` sur le HelmRelease d'Infisical réel (chart `infisical-standalone` `1.12.13` et `values.infisical.image: {repository: infisical/infisical, tag: "v0.167.23"}`) → deux `Dep` : le chart (ligne du `version`) et l'image `infisical/infisical` `v0.167.23` à la ligne du `tag`, `Owner: infisical`, `Namespace: infisical`. Cas : `registry`+`repository`+`tag` (nom `registry/repository`) ; `tag` sans `repository` (ignoré) ; tag variable (`{{ }}`) ou `latest` sans valeur (ignoré / flottant comme aujourd'hui) ; tag numérique non quoté (`tag: 1.25`). `TestRewriteHelmValuesTag` : `Rewrite` change la ligne `tag: "v0.167.23"` en `tag: "v0.167.28"` en gardant les guillemets, et ne touche pas la ligne `repository`.
- [ ] **Code** : dans la branche `HelmRelease`, parcourir `spec.values` avec `walk` : tout mapping `image` (ou nommé `*image`) ayant `repository` et `tag` scalaires donne un `Dep{Kind: KindImage}` (nom = `registry/repository` si `registry`). Renseigner `Owner` et `Namespace` à partir de `metadata`. Vérifier que `rewriteLine` accepte un tag précédé de `"` (c'est déjà le cas).
- [ ] **Commit** : « Versions : tags d'image des values d'un HelmRelease, nom et espace de noms de l'objet ».

### Tâche 4 : table `repo_prs`

**Fichiers :** créer `internal/store/repo_prs.go`, `internal/store/repo_prs_test.go` ; `internal/store/store.go` (schéma dans `Open`).

**Interfaces — produit :**
```go
type RepoPR struct {
    Scope string; Number int; Title, URL, Branch string
    Draft, Merged, Conflict bool; CI string
    UpdatedAt, MergedAt time.Time
    Changes []PRChange
}
type PRChange struct{ File, Old, New, Context string } // Old/New : valeurs de version avant/après ; Context : lignes voisines du hunk
func (s *Store) ReplaceRepoPRs(ctx context.Context, scope string, prs []RepoPR) error // remplace tout le dépôt
func (s *Store) RepoPRs(ctx context.Context) ([]RepoPR, error)
func (s *Store) RepoPRUpdated(ctx context.Context, scope string) (map[int]time.Time, error) // pour ne relire les fichiers que des PR modifiées
func (s *Store) PurgeRepoPRs(ctx context.Context, keepScopes []string) error // dépôts retirés des réglages
```
- [ ] **Tests** : `TestReplaceRepoPRsIsPerScope` (remplacer le dépôt A n'efface pas B) ; `TestRepoPRsRoundTripChanges` (plusieurs changements par PR) ; `TestPurgeRepoPRs` ; `TestPurgeBumpsOfRemovedRepo` (les lignes `bumps` d'un dépôt retiré partent aussi : ajouter `PurgeBumps(ctx, keepScopes)`, `conteneurs` toujours gardé).
- [ ] **Code** : tables `repo_prs` et `repo_pr_changes` créées dans le schéma, remplacement dans une transaction.
- [ ] **Commit** : « Store : demandes de fusion des dépôts ».

### Tâche 5 : lecture d'un patch et rattachement PR → dépendance

**Fichiers :** créer `internal/bump/prmatch.go`, `internal/bump/prmatch_test.go`.

**Interfaces — produit :**
```go
type Change struct{ File, Old, New, Context string }
func ParsePatch(file, patch string) []Change             // une entrée par ligne de version modifiée (paire - / +)
func Matches(c Change, d Dep) bool                       // rattachement strict
```
`Matches` : même `File`, `c.Old` égal à `d.Current` (comparaison sans guillemets), et le dernier segment du nom de `d.Name` apparaît dans `c.Context` ou dans la ligne modifiée. Sinon faux (jamais approximatif).

- [ ] **Tests** : `TestParsePatchInfisicalTag` (diff de la PR #457 : hunk avec `repository: infisical/infisical` en contexte, `-        tag: "v0.167.23"`, `+        tag: "v0.167.28"` → un `Change{Old:"v0.167.23", New:"v0.167.28"}`, contexte contenant `infisical/infisical`) ; `TestParsePatchChartVersion` (PR #448 : `version: "1.12.13"` → `1.12.18`) ; `TestParsePatchGroup` (plusieurs hunks et lignes) ; `TestMatchesRequiresNameAndFile` (même version `7-alpine` dans deux fichiers : seul le bon fichier correspond ; même fichier, autre image de même tag : faux).
- [ ] **Code** : analyse des en-têtes de hunk `@@`, paires `-`/`+` adjacentes, extraction de la valeur après `:` ou `=` ou `:` d'une référence d'image.
- [ ] **Commit** : « Versions : lire le patch d'une PR et le rattacher strictement à une dépendance ».

### Tâche 6 : synchronisation des PR dans le `Bumper` rechargeable

**Fichiers :** `internal/collector/bumps.go` (+`bumps_test.go`), `internal/collector/bump_repos.go` (nouveau), `cmd/argonis/main.go`.

**Interfaces — produit :**
```go
type BumperConfig struct {
    Repos []BumpRepo; Token string; Every, PREvery time.Duration; GitHubBase string
}
func (b *Bumper) Apply(cfg BumperConfig)                     // sûr en concurrence, remplace dépôts, jeton, intervalles
func (b *Bumper) SyncPRs(ctx context.Context) error         // un cycle ; jamais deux en même temps
func ExpandRepos(ctx context.Context, gh *github.Client, entries []BumpRepo) ([]BumpRepo, []string) // github:org/* → dépôts ; avertissements
```
`BumpRepo` gagne `Group string` (entrée d'origine, vide si explicite). Pour `github:org/*`, `Name` = nom du dépôt, `URL` = `https://github.com/org/nom.git`, `Branch` vide.

- [ ] **Tests** : `TestSyncPRsStoresMatchableChanges` (faux GitHub : une PR ouverte avec patch ; après `SyncPRs`, `RepoPRs` rend la PR et son `Change`) ; `TestSyncPRsOnlyReadsFilesOfChangedPRs` (deuxième cycle sans changement : zéro appel `/files`) ; `TestSyncPRsKeepsOldOnError` (le faux GitHub répond 502 : la table garde l'ancien état et `MetaBumpMessage` dit pourquoi, sans le jeton) ; `TestSyncPRsIgnoresNonRenovate` (auteur et branche non Renovate écartés ; critère : auteur contient `renovate` ou branche `renovate/…`) ; `TestExpandOrgSkipsArchived` ; `TestApplyRemovesRepoData` (un dépôt retiré des réglages : ses `bumps` et `repo_prs` partent) ; `TestSyncNeverOverlaps` (deux appels simultanés : un seul s'exécute, `-race`) ; `TestPRSyncDoesNotBlockLoop` (lecteur GitHub lent : `Loop` continue de traiter une demande de vérification).
- [ ] **Code** : `Loop` pilote deux minuteurs (vérification des versions et PR) ; `Apply` protégé par mutex ; `SyncPRs` : pour chaque dépôt GitHub, `PRs`, relire `PRFiles` des seules PR nouvelles ou dont `UpdatedAt` a changé (via `RepoPRUpdated`), `ParsePatch`, `ReplaceRepoPRs`. Le jeton de lecture vaut `connectors.github_token`, à défaut `ARGONIS_GITHUB_TOKEN`. Dans `runCollect`, créer le `Bumper` même si l'intervalle est nul au départ, et l'alimenter depuis `reloader` (`b.Apply(...)`) ; `Every == 0` ou `off` : pas de vérification, rien d'autre.
- [ ] **Commit** : « Collecteur : surveillance des dépôts rechargeable et synchronisation des PR Renovate ».

### Tâche 7 : rattachement dépôt → cible (automatique et configurable)

**Fichiers :** `internal/store/actions.go`, créer `internal/store/repo_map.go`, `internal/store/repo_map_test.go`.

**Interfaces — produit :**
```go
type RepoMapRule struct{ Repo, Prefix, TargetGlob string } // « dépôt:préfixe=motif », motif sur l'identifiant ou le nœud de la cible
func ParseRepoMap(s string) []RepoMapRule
func declaredFor(f *Finding, cands []Bump, rules []RepoMapRule) (matched []Bump, ambiguous bool)
```
Règles, dans l'ordre : (1) déploiement Flux Helm : `Dep.Owner` = `Deploy.Release` et `Dep.Namespace` = `Deploy.Namespace` ; (2) une règle `repo_map` dont `Repo`/`Prefix` couvrent le fichier : la dépendance ne vaut que pour les cibles dont le nœud ou l'id satisfait le motif ; (3) chemin du fichier contenant un segment égal au nom de cluster du nœud (`infra.tooling.tooling-manager-01` → `tooling`) ; (4) sinon, si plusieurs candidates restent : toutes gardées avec `ambiguous = true`. Le store charge les règles depuis `meta.settings_view`/réglages (clé `connectors.repo_map`).

- [ ] **Tests** : `TestDeclaredForFluxRelease` ; `TestDeclaredForRepoMapRule` (`fluxcd-calebasse:apps/overlays/prod/=*prod*` écarte la déclaration de l'overlay dev pour une cible `…calebasse-prod…`) ; `TestDeclaredForClusterPathSegment` ; `TestDeclaredForAmbiguous` (redis déclaré dans deux fichiers sans règle : les deux, `ambiguous`) ; `TestParseRepoMapRejectsBadLine`.
- [ ] **Code** : `Bump` gagne `Owner`, `Namespace` (colonnes ajoutées au schéma `bumps`, remplies par `check`) ; `addAction` remplace la boucle sur `bumps.declared[...]` par `declaredFor` ; `Action` gagne `DeclAmbiguous bool`.
- [ ] **Commit** : « Actions : rattacher les déclarations aux cibles (Flux, règles configurables, chemin) ».

### Tâche 8 : PR dans les actions et les étapes

**Fichiers :** `internal/store/actions.go`, `internal/store/actions_deploy.go` (+tests), `internal/remote/actions.go`, `docs/api.md`.

**Interfaces — produit :** `ActionDecl` gagne `PR *ActionPR` ; `ActionPR{Number int; URL, Title, To, State string; CI string}` avec `State` ∈ `open`, `draft`, `conflict`, `merged`. Plusieurs PR sur une dépendance : toutes dans `ActionDecl.PRs []ActionPR`, `PR` = la mise en avant (plus petite version ≥ `Latest`, sinon la plus récente).

- [ ] **Tests** : `TestActionStepsMergeRenovatePR` (action Infisical : étapes « Fusionner la PR #457 : infisical/infisical v0.167.23 → v0.167.28 (`flux/tooling/apps/infisical/helmrelease.yaml` ligne 25) » ; commande vide ; ni `kubectl` ni `argonis bump apply`) ; `TestActionStepsWarnWhenPRBehindLatest` (PR vers 0.167.28 alors que `Latest` = 0.168.0 : « une version plus récente existe ») ; `TestActionStepsConflictAndFailedCI` ; `TestMergedPRWaitsForDeploy` (fusionnée depuis 2 h : « fusionnée, en attente du déploiement par Flux », pas de proposition de PR) ; `TestNoPRFallsBackToBumpApply` ; `TestNoRepoMentionsConnector` (sans aucun dépôt : ligne « aucun dépôt connecté… ») ; `TestAmbiguousDeclarationsSaySo` ; remote : `declared[].pr` et `declared[].prs` présents (additifs), absents si pas de PR.
- [ ] **Code** : `actionLinks` charge `RepoPRs`, rattache par `bump.Matches` (conversion `PRChange` → `bump.Change`) ; `declSteps` et la commande de `actions_deploy.go` ; indexer aussi les dépendances déclarées qui ont une PR même sans `Latest`. `docs/api.md` : nouveaux champs.
- [ ] **Commit** : « Actions : fusionner la PR Renovate au lieu d'une commande à la main ».

### Tâche 9 : détection du déploiement par la charge de travail

**Fichiers :** `internal/kube/kube.go` (+`kube_test.go`), `internal/collector/project.go` si besoin.

- [ ] **Test** : `TestContainersMergeWorkloadLabels` (faux serveur Kubernetes : pod sans labels Flux, Deployment propriétaire avec `helm.toolkit.fluxcd.io/name: infisical`, `helm.toolkit.fluxcd.io/namespace`, `helm.sh/chart: infisical-standalone-1.12.13`) → les labels du conteneur contiennent les labels Flux et chart ; `DeployOf` rend `Manager = flux-helm`, `Release = infisical`. `TestWorkloadListForbiddenIsHarmless` (403 sur les Deployments : comportement actuel, aucune erreur).
- [ ] **Code** : lister une fois par cycle `/apis/apps/v1/deployments`, `statefulsets`, `daemonsets` (facultatif, par pages) ; table `ns/kind/nom → labels` ; fusionner dans `labels` du conteneur les clés `helm.toolkit.fluxcd.io/*`, `kustomize.toolkit.fluxcd.io/*`, `argocd.argoproj.io/instance`, `helm.sh/chart`, `app.kubernetes.io/managed-by` (celles du pod prévalent). Le propriétaire d'un pod : `ownerReferences` (ReplicaSet → Deployment par le nom sans suffixe de hachage, comme `workload` le fait).
- [ ] **Commit** : « Kubernetes : lire les labels Flux, Argo CD et Helm sur la charge de travail ».

### Tâche 10 : test du connecteur, commande CLI et dashboard

**Fichiers :** `internal/store/meta.go`, `internal/collector/bumps.go`, `internal/remote/settings.go`, `internal/web/settings.go` (+templates), `cmd/argonis/bump.go`, tests, `docs/api.md`.

**Interfaces — produit :** clés `meta` : `connector_test_request`, `connector_test_result` (JSON `{at, ok, message, repos[{name, ok, message}], prs}`) ; route `POST /api/v1/settings/test-connector` (additive) et bouton « Tester le connecteur » du dashboard (POST `/settings/test-connector`, `HX-Request`) qui déposent la demande ; le collecteur l'exécute (`Bumper.TestConnector`) : jeton valide (`Check`), chaque dépôt joignable, nombre de PR vues, motif par échec ; le résultat est dans la réponse de `GET /api/v1/settings` (`connector_test`, additif) et affiché sur la page.

- [ ] **Tests** : `TestConnectorTestDepositsRequest` (web et API : `HX-Request` exigé, 401 sans session) ; `TestConnectorTestReportsPerRepo` (un dépôt OK, un 404 : « dépôt introuvable ou jeton sans accès ») ; `TestConnectorTestResultHasNoToken` ; `TestBumpApplyReadsEffectiveSettings` (`repoDir` retrouve un dépôt déclaré seulement dans les réglages).
- [ ] **Code** : sur le modèle de `notify_test_request`/`testAlertTick` ; `cmd/argonis/bump.go` lit `settings.Effective` comme `runNotify`.
- [ ] **Commit** : « Connecteur de dépôts : test depuis le dashboard et l'API, commande bump sur les réglages effectifs ».

### Tâche 11 : documentation et vérification de bout en bout

**Fichiers :** `README.md`, `docs/api.md`, `docs/superpowers/specs/…-design.md` (statut).

- [ ] **README** : section « Connecter vos dépôts » (jeton en lecture seule : droits contenus et pull requests ; lignes `nom=url@branche` et `github:org/*` ; `repo_map` ; ce que montre l'action : fichier, ligne, PR ; PR fusionnées 48 h ; limites : GitHub seulement, un seul jeton de lecture ; exemple pour `infra`, `calebasse` et `fluxcd-calebasse`).
- [ ] **Test de bout en bout** : `TestEndToEndInfisicalAction` (faux GitHub + clone local d'un dépôt de test reproduisant `helmrelease.yaml` d'Infisical + faux déploiement Flux : l'action finale dit « Fusionner la PR #457 », sans commande).
- [ ] **Vérification** : `gofmt -l .` vide ; `go vet ./...` ; `go test ./... -count=1` (hors `TestAnnotateGo`) ; `go test -race ./internal/collector ./internal/store ./internal/github ./internal/bump ./internal/kube ./internal/web ./internal/remote ./internal/settings`.
- [ ] **Commit** : « Docs : connecteur de dépôts et PR Renovate ».
