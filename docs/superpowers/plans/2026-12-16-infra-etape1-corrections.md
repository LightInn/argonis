# Argonis sur infra Incus/k3s : étape 1 (corrections sans dépendance) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Que les images privées de Harbor soient lues (condensat disparu, identifiants k3s, API lente), que `library/*` puisse être déclaré « développé » depuis les réglages, et que l'action d'hôte donne la commande de votre outil (Ansible/`cli.sh`) au lieu de `apt upgrade`.

**Architecture:** Trois changements indépendants dans le binaire Go : repli sur le tag dans `internal/kube`, deux nouveaux réglages dans `internal/settings` (pris en compte par le collecteur et par `store.hostSteps`). Aucun accès GitHub ici.

**Tech Stack:** Go 1.27, `go-containerregistry` v0.21.7 (dont `pkg/registry` pour un registre en mémoire dans les tests), SQLite.

**Spec:** `docs/superpowers/specs/2026-12-16-infra-incus-k3s-design.md` (étape 1, points 1 à 4). Les étapes 2 (lecture du repo infra), 3 (ouverture de PR) et les commandes `cli.sh` du repo `infra` auront chacune leur plan : elles ne dépendent pas de celui-ci pour être écrites.

## Global Constraints

- Code, commentaires, interface et docs **en français**.
- `gofmt -l .` doit être vide ; `make vet` et `make test` passent.
- Les secrets ne sortent jamais (HTML, API, MCP). Aucun des deux nouveaux réglages n'est secret.
- Champs d'API additifs seulement. Les réglages passent par `settings.Fields` : dashboard et API les reprennent sans autre changement.
- Pas de ligne d'attribution dans les messages de commit. Ne commiter que ses propres fichiers (d'autres sessions peuvent travailler dans le dépôt).
- Sans les nouveaux réglages, le comportement actuel est strictement inchangé.
- Cas réels qui motivent le plan (rapport d'analyse d'Argonis sur l'infra) : `consult-api` NOT_FOUND (tâche 1), `crowdsec-ui` UNAUTHORIZED (tâche 4), staging et feat « liste des pods : délai dépassé » (tâche 5).
- Prérequis : la commande `go` n'est pas dans le PATH de la session de rédaction de ce plan ; la retrouver (mise, asdf, `/usr/local/go`…) avant la tâche 1.

## Review Focus

- Tag modifié depuis : le repli analyse l'image du tag, qui peut différer de celle qui tourne. Un test vérifie qu'il ne plante pas et le journal le dit.
- Erreur d'authentification (401/403) ou serveur (5xx) du registre : **pas** de repli silencieux, l'erreur d'origine remonte.
- Image sans tag (`repo@sha256:…`, ex. `excalidraw`) : pas de repli possible, message clair « image absente du registre ».
- `registries.yaml` absent, mal formé ou sans bloc `auth` : aucun plantage, aucun identifiant dans les journaux ni les erreurs.
- Réessai de l'API Kubernetes : jamais sur 403/404, un seul sur délai dépassé.
- `origin.own_images` avec lignes vides, espaces, motifs en double : ignorés proprement, pas de motif vide qui rendrait tout « développé ».
- `host.update_commands` avec ligne sans `=`, cible inconnue, commande contenant `=` ou `'` : ligne mal formée ignorée, le reste de la commande est conservé intact.

---

### Task 1: Repli sur le tag quand le condensat n'est plus dans le registre

**Files:**
- Modify: `internal/kube/kube.go` (struct `pull` ligne ~57, remplissage ligne ~318, `SaveImage` lignes 453-485)
- Test: `internal/kube/kube_test.go`

**Interfaces:**
- Produces: `pull` gagne `tagRef string` (« repo:tag », vide si l'image est donnée par condensat seul). Nouvelle fonction `tagRefOf(image string) string` : renvoie `repo:tag` ou `""` si l'image n'a pas de tag ou porte déjà un `@`. Nouvelle erreur `ErrImageMissing` (`errors.New("image absente du registre")`), enveloppée dans le message quand le condensat **et** le tag sont introuvables (ou quand il n'y a pas de tag).

- [ ] **Step 1: Write the failing tests** dans `internal/kube/kube_test.go`

```go
func TestTagRefOf(t *testing.T) {
	cases := map[string]string{
		"harbor.x/calebasse/api:debug-glibc": "harbor.x/calebasse/api:debug-glibc",
		"nginx:1.31-alpine":                  "nginx:1.31-alpine",
		"excalidraw/excalidraw@sha256:abc":   "",
		"localhost:5000/app":                 "", // pas de tag : « :5000 » est un port
		"harbor.x/a/b:1@sha256:abc":          "",
	}
	for in, want := range cases {
		if got := tagRefOf(in); got != want {
			t.Errorf("tagRefOf(%q) = %q, attendu %q", in, got, want)
		}
	}
}
```

Puis `TestSaveImageFallsBackToTag` : démarrer `registry.New()` (`github.com/google/go-containerregistry/pkg/registry`) dans un `httptest.Server`, y pousser avec `crane`/`remote.Write` une petite image `random.Image(64, 1)` sous le tag `app:debug`, construire un `Client` dont `pulls["sha256:gone"] = pull{ref: host+"/app@sha256:<digest inexistant>", tagRef: host+"/app:debug"}` ; assertions : `SaveImage(ctx, "sha256:gone", t.TempDir())` renvoie un chemin existant, sans erreur.
Puis trois tests de même forme, tous sur ce registre : `TestSaveImageNoFallbackOnAuthError` (le serveur est enveloppé d'un handler qui répond 401 à tout : l'erreur renvoyée n'est **pas** `ErrImageMissing` et le tag n'est jamais demandé, compter les requêtes sur `/manifests/app:debug`), `TestSaveImageMissingEverywhere` (ni condensat ni tag : `errors.Is(err, ErrImageMissing)`), `TestSaveImageDigestOnlyImage` (`tagRef == ""`, condensat absent : `errors.Is(err, ErrImageMissing)`).

- [ ] **Step 2: Run to verify failure**

Run: `go test ./internal/kube -run 'TagRefOf|SaveImage' -v`
Expected: FAIL (`tagRefOf`, `ErrImageMissing`, champ `tagRef` non définis).

- [ ] **Step 3: Implement** dans `internal/kube/kube.go`

Ajouter `tagRef` à `pull`, le renseigner ligne ~318 avec `tagRefOf(ct.Image)` préfixé par le dépôt (même découpage que `pullRef`). Extraire de `SaveImage` une méthode `fetch(ctx, refStr string, p pull) (v1.Image, name.Reference, error)` qui fait `ParseReference` + `remote.Image` avec le trousseau et la plate-forme actuels. `SaveImage` appelle `fetch` sur `p.ref` ; si l'erreur est un `*transport.Error` de code HTTP 404 (`transport.Error.StatusCode`) et que `p.tagRef != ""`, journaliser en `slog.Warn` « condensat absent, analyse du tag actuel, qui peut différer de l'image exécutée » puis réessayer avec `p.tagRef`. Si ce second essai est aussi en 404, ou s'il n'y a pas de tag, renvoyer `fmt.Errorf("%w : %s (retirée du registre, nettoyée ou chargée à la main)", ErrImageMissing, p.ref)`. Toute autre erreur (401, 403, 5xx, réseau) est renvoyée telle quelle, sans repli. L'archive se écrit avec la référence qui a réussi.

- [ ] **Step 4: Run to verify pass**

Run: `go test ./internal/kube -v && go vet ./internal/kube`
Expected: PASS, aucun avertissement.

- [ ] **Step 5: Commit**

```bash
git add internal/kube/kube.go internal/kube/kube_test.go
git commit -m "Kubernetes : repli sur le tag quand le condensat de l'image n'est plus dans le registre"
```

---

### Task 2: Réglage `origin.own_images`

**Files:**
- Modify: `internal/settings/settings.go` (entrée dans `Fields` ~ligne 71, `Effective` ~ligne 280, `valueOf` ~ligne 406), `internal/config/config.go:39`, `cmd/argonis/main.go` (`reloader`, ~ligne 170), `internal/collector/inventory.go` si le champ `OwnImages` de l'`Inventorier` doit être mis à jour à chaud
- Test: `internal/settings/settings_test.go`

**Interfaces:**
- Produces: clé de réglage `origin.own_images` (groupe `GroupScan`, `Kind: List`, un motif par ligne). `Effective` ajoute ses lignes (non vides, espaces retirés) à `cfg.OwnImages`, qui reste la chaîne séparée par `splitList` (voir `cmd/argonis/connectors.go:23`). Pas de changement de `collector.PrivateImage` ni de `mirrorPaths`.

- [ ] **Step 1: Write the failing tests** dans `internal/settings/settings_test.go`

```go
func TestEffectiveOwnImages(t *testing.T) {
	base := config.Config{OwnImages: "ghcr.io/moi/*"}
	v := Values{"origin.own_images": "harbor.tools.rhzmatik.com/library/*\n\n  \nharbor.tools.rhzmatik.com/library/*\n"}
	got, err := Effective(base, v)
	if err != nil { t.Fatal(err) }
	pats := strings.Fields(strings.ReplaceAll(got.OwnImages, ",", " "))
	want := []string{"ghcr.io/moi/*", "harbor.tools.rhzmatik.com/library/*"}
	if !reflect.DeepEqual(pats, want) { t.Fatalf("motifs = %v, attendu %v", pats, want) }
	if valueOf("origin.own_images", got) == "" { t.Fatal("valueOf ne rend pas le réglage") }
}
```

Adapter la façon de découper `got.OwnImages` à ce que fait réellement `splitList` (regarder sa définition dans `cmd/argonis/connectors.go` : virgules ou retours à la ligne) ; l'assertion garde le même sens : deux motifs, sans doublon ni vide.
Ajouter un test dans `internal/collector` (`TestOwnImagesForceLibrary`) : avec `OwnImages: []string{"harbor.x/library/*"}`, `matchesAny(...)` est vrai pour `harbor.x/library/docs-quartz:0.2.1` et faux pour `harbor.x/proxy/redis:7`, alors que `PrivateImage("harbor.x/library/docs-quartz:0.2.1")` reste faux (c'est le trou que ce réglage comble).

- [ ] **Step 2: Run to verify failure**

Run: `go test ./internal/settings ./internal/collector -run 'OwnImages' -v`
Expected: FAIL (clé inconnue).

- [ ] **Step 3: Implement**

Entrée `Fields` : `{Key: "origin.own_images", Group: GroupScan, Label: "Images développées par vous", Kind: List, Help: "Un motif par ligne (harbor.exemple.fr/calebasse/*). Les images d'un registre privé sont déjà comptées comme les vôtres, sauf celles des projets de cache ou de miroir ; ce réglage ajoute celles que cette règle manque (par exemple le projet library de Harbor). L'environnement ARGONIS_OWN_IMAGES est conservé."}`. Dans `Effective` : fusionner avec `base.OwnImages` en dédoublonnant. Dans `valueOf` : renvoyer `c.OwnImages` mis au format liste (une ligne par motif). Dans `reloader` : après `c.Sources = machineSources(cfg)`, répercuter `splitList(cfg.OwnImages)` sur l'inventorieur du collecteur ; si `splitList` est local à `connectors.go`, le réutiliser depuis `main.go` (même paquet `main`). Vérifier à la main dans le code que le collecteur relit bien `OwnImages` à chaque inventaire (sinon le champ doit être lu depuis `c` et non copié une fois).

- [ ] **Step 4: Run to verify pass**

Run: `go test ./internal/settings ./internal/collector ./cmd/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/settings internal/config cmd/argonis internal/collector
git commit -m "Réglage des images développées par vous (origin.own_images), pour les projets de registre privé rangés en cache par défaut"
```

---

### Task 3: Réglage `host.update_commands`

**Files:**
- Modify: `internal/settings/settings.go` (entrée `Fields`, `Effective`, `valueOf`), `internal/store/actions_deploy.go:15-47` (`hostSteps`), `internal/store/actions.go:588` (appel) et `buildActions` (~ligne 241), un nouveau `internal/store/hostcmd.go`
- Test: `internal/store/actions_test.go`, `internal/store/hostcmd_test.go`

**Interfaces:**
- Produces: `func ParseHostCommands(raw string) map[string]string` dans `internal/store/hostcmd.go` : une ligne `cible=commande` ; coupe au **premier** `=` ; ignore lignes vides, commentaires `#`, lignes sans `=` ou à cible/commande vide ; la clé `*` vaut pour toutes les cibles. `func (s *Store) HostCommands(ctx) (map[string]string, error)` lit `meta.settings` (JSON, clé `"host.update_commands"`) avec une constante locale `metaSettings = "settings"` (le paquet `settings` importe `store`, pas l'inverse). `hostSteps(a *Action, x *actAcc, target string, override string) ([]string, string)` : `override` non vide remplace la commande, sans `sudo` ni enveloppe `incus exec`.
- Consumes: `settings.Fields` / `Effective` / `valueOf` du Task 2 pour la forme (aucune dépendance de code).

- [ ] **Step 1: Write the failing tests**

`TestParseHostCommands` :
```go
got := ParseHostCommands("# note\ninfra=./cli.sh host upgrade\n*=ansible-playbook x.yaml -e a=b\nsansegal\n=vide\ncible=\n  dev =  echo 'a'  \n")
want := map[string]string{"infra": "./cli.sh host upgrade", "*": "ansible-playbook x.yaml -e a=b", "dev": "echo 'a'"}
// reflect.DeepEqual(got, want)
```
`TestHostActionUsesConfiguredCommand` (dans `actions_test.go`, sur le modèle du test ligne ~92 qui attend `sudo apt update && sudo apt upgrade -y`) : même scénario, après avoir enregistré `host.update_commands` = `vps1=./cli.sh host upgrade` dans `meta.settings`, l'action hôte a `Command == "./cli.sh host upgrade"` et une étape qui ne dit plus « Se connecter à vps1 ». Variante : cible `vps2` non listée et pas de `*` : commande inchangée (`sudo apt update && …`). Variante `*` : appliquée à `vps2`. L'étape « Redémarrer si le noyau a été mis à jour » est conservée dans tous les cas.

- [ ] **Step 2: Run to verify failure**

Run: `go test ./internal/store -run 'HostCommands|ConfiguredCommand' -v`
Expected: FAIL (fonctions inconnues).

- [ ] **Step 3: Implement**

`ParseHostCommands` et `HostCommands` dans `hostcmd.go`. `buildActions` charge la table une fois (erreur de lecture : table vide, jamais d'échec du plan d'action) et la transmet à `howTo`/`hostSteps` ; choix de la ligne : cible exacte, sinon `*`. Avec override, les étapes deviennent : « Lancer la procédure de votre outil de déploiement pour <cible> (voir la commande). » + l'étape noyau existante. Entrée `Fields` : `{Key: "host.update_commands", Group: GroupScan, Label: "Mise à jour des machines (commandes)", Kind: List, Help: "Une ligne par machine : nom=commande (ex. infra=./cli.sh host upgrade). * vaut pour toutes. Sert quand vos machines se mettent à jour par Ansible, Terraform ou un script plutôt que par apt à la main."}`, avec `Effective` et `valueOf` comme les autres champs. Vérifier que l'enregistrement d'un réglage invalide le cache de lecture du snapshot (`actionsOnce`) : sinon le nouveau texte n'apparaît qu'après le prochain scan ; si besoin, appeler `InvalidateReadCache` depuis le chemin d'enregistrement.

- [ ] **Step 4: Run to verify pass**

Run: `go test ./internal/store ./internal/settings ./internal/web -v && go vet ./...`
Expected: PASS ; le test existant ligne 92 passe toujours (comportement par défaut inchangé).

- [ ] **Step 5: Commit**

```bash
git add internal/store internal/settings
git commit -m "Réglage des commandes de mise à jour des machines : l'action d'hôte donne la procédure de votre outil"
```

---

### Task 4: Identifiants de registre lus là où k3s les met

Cas observé : `crowdsec-ui` en UNAUTHORIZED. Les nœuds k3s reçoivent les identifiants Harbor par `/etc/rancher/k3s/registries.yaml` (playbook `configure-k3s-registry` du repo infra), pas par des `imagePullSecrets` : les pods n'ont donc aucun secret à lire. Le collecteur d'une VM k3s tourne en root sur la même machine et peut lire ce fichier.

**Files:**
- Create: `internal/kube/registries.go`
- Modify: `internal/kube/kube.go` (`keychain`, ~ligne 489 ; message d'erreur de `SaveImage`)
- Test: `internal/kube/registries_test.go`, `internal/kube/kube_test.go`

**Interfaces:**
- Produces: `func RegistriesKeychain(path string) authn.Keychain` : lit un `registries.yaml` k3s (`configs.<hôte>.auth.{username,password}`, éventuellement `auth.auth` base64 « user:mot de passe » ; l'hôte est une clé de `configs`). Fichier absent ou illisible : renvoie un trousseau vide (jamais d'erreur ni de panique). Constante `DefaultRegistriesFile = "/etc/rancher/k3s/registries.yaml"`. Champ `Client.RegistriesFile string` (vide : la constante).
- Consumes: `secretKeychain` et `learned` de `kube.go`.
- Ordre de résolution dans `keychain` : `imagePullSecrets` du pod, puis `learned` (identifiants vus sur d'autres pods du même collecteur), puis `RegistriesKeychain`, puis `authn.DefaultKeychain`.

- [ ] **Step 1: Write the failing tests**

`TestRegistriesKeychain` : écrire dans `t.TempDir()` un fichier avec `configs: {"harbor.x": {auth: {username: robot$argonis, password: s3cret}}, "autre.y": {auth: {auth: "dTpw"}}}` ; `Resolve` sur `harbor.x` donne `AuthConfig{Username:"robot$argonis", Password:"s3cret"}`, sur `autre.y` donne `u`/`p`, sur `inconnu.z` donne `authn.Anonymous`. `TestRegistriesKeychainMissingFile` : chemin inexistant, `Resolve` rend `authn.Anonymous` sans erreur. `TestSaveImageUsesRegistriesFile` : registre en mémoire (voir tâche 1) derrière un handler qui exige `Authorization: Basic` ; sans `RegistriesFile` l'erreur est le 401 d'origine, avec un fichier valide le téléchargement réussit. `TestSaveImageUnauthorizedMessage` : l'erreur du 401 contient « refus d'accès » et le nom du registre, et ne contient jamais le mot de passe.

- [ ] **Step 2: Run to verify failure**

Run: `go test ./internal/kube -run 'Registries|Unauthorized' -v`
Expected: FAIL (symboles absents).

- [ ] **Step 3: Implement**

Analyse YAML avec la bibliothèque déjà présente dans `go.mod` (sinon `sigs.k8s.io/yaml` ou `gopkg.in/yaml.v3` ; en ajouter une seulement si aucune n'y est). Ne jamais journaliser ni renvoyer un identifiant. Dans `SaveImage`, sur une `*transport.Error` 401/403, envelopper : « refus d'accès de <registre> (aucun identifiant connu : imagePullSecrets, registries.yaml ou ~/.docker/config.json) ».

- [ ] **Step 4: Run to verify pass**

Run: `go test ./internal/kube -v && go vet ./internal/kube`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/kube
git commit -m "Kubernetes : identifiants de registre lus dans registries.yaml de k3s et ceux appris des autres pods"
```

---

### Task 5: API Kubernetes lente (staging, feat)

Cas observé : `liste des pods : … context deadline exceeded (Client.Timeout exceeded while awaiting headers)` sur staging et feat, alors que dev répond. Cause réelle non prouvée (VM chargée, etcd lent, réseau) : cette tâche rend la liste robuste et l'erreur lisible ; le diagnostic se fait sur la VM (voir note finale).

**Files:**
- Modify: `internal/kube/kube.go` (`Containers` ~ligne 264, `getJSON`, deux constructeurs de `http.Client`)
- Test: `internal/kube/kube_test.go`

**Interfaces:**
- Produces: constante `podPageSize = 100` (remplace 500) ; `func (c *Client) getJSON` réessaie **une fois** sur timeout ou erreur réseau temporaire (jamais sur 4xx) ; délai par requête `60s` conservé mais le délai total d'une liste de pods est porté par le `ctx` du collecteur.

- [ ] **Step 1: Write the failing tests**

`TestContainersPagesBy100` : serveur qui compte la valeur `limit` reçue sur `/api/v1/pods` : toujours 100. `TestContainersRetriesOnce` : le premier appel dépasse le délai (handler qui dort au-delà du `http.Client.Timeout` réglé à 50 ms dans le test), le second répond : `Containers` réussit. `TestContainersNoRetryOnForbidden` : 403 renvoyé, un seul appel reçu. `TestContainersTimeoutMessage` : deux timeouts de suite : l'erreur dit « l'API Kubernetes de <base> ne répond pas dans le délai » et non le texte brut de `net/http`.

- [ ] **Step 2: Run to verify failure**

Run: `go test ./internal/kube -run 'Containers' -v`
Expected: FAIL.

- [ ] **Step 3: Implement** : page de 100, un seul réessai sur `net.Error` avec `Timeout()` vrai, message clair. Ne pas toucher au comportement quand la liste réussit.

- [ ] **Step 4: Run to verify pass**

Run: `go test ./internal/kube -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/kube
git commit -m "Kubernetes : listes de pods par pages de 100, un réessai sur délai dépassé, message lisible"
```

**Note de diagnostic (pas du code, côté VM staging)** : `curl -sk --max-time 10 -w '%{time_total}\n' https://10.42.0.1:6443/livez` puis `kubectl get --raw /readyz?verbose`. Si `/livez` est lent, c'est la VM (CPU, disque, etcd) et non Argonis.

---

### Task 6: Documentation, vérification complète

**Files:**
- Modify: `README.md` (autour de la ligne 476, section origine ; section Kubernetes/registres), `docs/api.md` seulement si la liste des clés de réglages y figure
- Test: aucun nouveau (suite complète)

- [ ] **Step 1: Documenter** dans `README.md` : le fichier `registries.yaml` de k3s lu automatiquement ; le réglage `origin.own_images` (et pourquoi `library` est un cas à déclarer), `host.update_commands`, et un paragraphe « Registre privé » : créer un compte robot Harbor en pull seul sur les projets lus par Argonis, et le placer dans `~/.docker/config.json` de l'utilisateur du collecteur (lu par le trousseau par défaut) pour les images dont les `imagePullSecrets` ne sont pas lisibles ; expliquer le message « image absente du registre ».
- [ ] **Step 2: Vérifier la suite entière**

Run: `gofmt -l . && make vet && make test`
Expected: `gofmt -l` vide ; vet et tests PASS.

- [ ] **Step 3: Commit**

```bash
git add README.md docs/api.md
git commit -m "Docs : images développées, commandes de mise à jour des machines, registre privé"
```

---

## Self-review

- **Couverture du spec (étape 1)** : repli sur le tag et message d'image absente → tâche 1 ; origine par registre (corrigée) → tâche 2 ; hôte géré par un outil → tâche 3 ; registres privés (compte robot) → tâche 4 (lecture de registries.yaml) et tâche 6 (docs). Rapport de fin d'analyse : crowdsec-ui → tâche 4, staging/feat → tâche 5. Les étapes 2 et 3 du spec et le travail côté `infra` ne sont pas dans ce plan, voulu (plans séparés).
- **Cohérence des noms** : `tagRef`/`tagRefOf`/`ErrImageMissing` (tâche 1) ; `origin.own_images` ; `host.update_commands`, `ParseHostCommands`, `HostCommands`, `hostSteps(..., override)` (tâche 3).
- **Hypothèses à vérifier à l'exécution** : la forme de `splitList` ; la façon dont le collecteur relit `OwnImages` à chaud ; l'invalidation du cache du snapshot après l'enregistrement d'un réglage. Chacune est nommée dans la tâche concernée.
