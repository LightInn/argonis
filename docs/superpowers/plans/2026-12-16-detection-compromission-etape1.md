# Détection de compromission, étape 1 (fichiers, hôte et VM) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Un contrôle quotidien, sobre en ressources, des signes d'intrusion sur l'hôte Incus (fichiers locaux) et ses VM (API Incus), avec état de référence validé par l'utilisateur, signaux, alertes, page du dashboard, API et outil MCP.

**Architecture:** Un paquet `internal/intrusion` (moteur sans dépendance au store : `Reader`, `Env` avec limiteur de débit et cache incrémental, `Check`, `Run`) ; le store garde références, signaux et passages ; le collecteur lance les contrôles dans un surveillant à part (modèle de `internal/collector/bumps.go`), un à la fois, à basse priorité, à l'heure creuse. Le web ne fait que lire et déposer des demandes dans `meta`.

**Tech Stack:** Go 1.27, SQLite (`modernc.org/sqlite`), `net/http` sur socket Unix pour Incus, html/template + htmx. Aucune nouvelle dépendance.

**Spec:** `docs/superpowers/specs/2026-12-16-detection-compromission-design.md` (l'étape 2, contrôles lourds de l'hôte, aura son plan).

## Global Constraints

- Code, commentaires, interface, docs **en français** ; `gofmt -l .` vide, `make vet`, `make test` passent. Branche `feat/detection-compromission` (cut de `origin/main`) ; la PR n° 23 modifie aussi `internal/settings/settings.go` et `internal/config/config.go` : conflits attendus et triviaux dans `Fields`/`Effective`/`valueOf`.
- Deux processus qui ne se parlent qu'à travers SQLite : le **web n'écrit que des demandes** (`meta`), jamais de signal ni de référence ; seul le collecteur écrit signaux et passages. Exception voulue : les actions humaines (valider la référence, trier un signal) sont écrites par le web, comme le suivi des failles.
- Champs d'API **additifs** seulement, documentés dans `docs/api.md`. Les POST du dashboard exigent l'en-tête `HX-Request`. CSP stricte : pas de script ni de style en ligne. Toute struct de données de page porte `Tab` et `Version`.
- `TestAlertFormat` (format des alertes de failles) ne change pas. Les alertes d'intrusion passent par `notify.Event` (`Tag: "INTRUSION"`).
- **Jamais de secret** : ni empreinte de mot de passe, ni contenu de `shadow`, ni clé privée dans la base, les journaux, les erreurs ou l'API. Seulement : empreintes SHA-256 de clés publiques, noms de comptes, adresses IP, empreintes de fichiers.
- Pas de ligne d'attribution dans les commits ni la PR. Ne commiter que ses propres fichiers.
- **Budget de performance (valeurs par défaut)** : 50 fichiers/s, 5 Mio/s, 1 Mio max par fichier, 256 Kio de fin de journal, 10 min par machine, une machine et un contrôle à la fois, heure de lancement 03:00, intervalle 24 h, priorité CPU du fil à 19. Aucun parcours récursif : seuls des dossiers de la liste fermée des contrôles sont listés, à un niveau.
- Gravités (valeurs stockées, en français) : `critique`, `haute`, `moyenne`, `basse`. Statuts de signal : `open`, `in_progress`, `accepted`, `false_positive`.
- Format d'alerte (écart assumé avec la conception, qui voulait un format à part) : on réutilise `notify.Event` : `ARGONIS [!] #INTRUSION - <machine>`, résumé `[<gravité>] <titre>`.

## Review Focus

- **Implant déjà présent au premier passage** : la référence est « à valider », jamais acceptée seule ; les règles absolues alertent quand même. Test : un compte UID 0 supplémentaire présent dès le premier passage produit un signal.
- **Machine arrêtée, fichier illisible, journal trop gros** : « contrôle impossible », jamais « propre » ; un contrôle qui n'a pas tourné ne ferme aucun signal et n'en crée aucun « retrait ».
- **Secrets** : un `shadow` de test avec un hachage `$6$…` ne laisse ce texte ni dans `Detail`, ni dans une empreinte stockée, ni dans un message d'erreur.
- **Bruit légitime** : réordonner les lignes d'`authorized_keys`, ou toucher la date d'un fichier sans changer son contenu, ne crée aucun signal ; un port ou une adresse SSH qui disparaît (rotation de journal, service arrêté) ne crée pas de « retrait ».
- **Chevauchement et heure** : deux passages ne se superposent jamais ; le rattrapage fonctionne autour de minuit et quand la machine était éteinte à l'heure prévue ; la boucle principale n'est pas bloquée par un passage.

---

### Task 1: Noyau du moteur : types, `Reader`, `Env`, limiteur de débit

**Files:**
- Create: `internal/intrusion/intrusion.go`, `internal/intrusion/env.go`, `internal/intrusion/throttle.go`, `internal/intrusion/memreader.go`
- Test: `internal/intrusion/env_test.go`, `internal/intrusion/throttle_test.go`

**Interfaces:**
- Produces (dans `intrusion.go`) :
  - `type Severity string` avec `SevCritical="critique"`, `SevHigh="haute"`, `SevMedium="moyenne"`, `SevLow="basse"` ; `type Kind string` avec `KindRule="rule"`, `KindState="state"`.
  - `type Observation struct{ Check, Key string; Kind Kind; Severity Severity; Title, Detail, Fingerprint, Path string; Size int64; ModTime time.Time }`.
  - `type Check struct{ ID string; Removal bool; Run func(ctx context.Context, e *Env) ([]Observation, error) }` (`Removal` : la disparition d'une clé est un changement).
  - `type FileInfo struct{ Size int64; ModTime time.Time; IsDir bool }` (`Size < 0` : inconnue ; `ModTime` nul : inconnue).
  - `type Reader interface { Stat(ctx, path string) (FileInfo, error); Read(ctx, path string, max int64) ([]byte, error); Tail(ctx, path string, max int64) ([]byte, error); List(ctx, dir string) ([]string, error) }` ; `List` renvoie les noms d'un seul niveau, triés.
  - Erreurs : `ErrNotExist`, `ErrTooLarge`, `ErrUnsupported`, `ErrUnreadable` (un fichier requis manque ou est illisible : le contrôle est « impossible »).
- Produces (dans `env.go`) : `type FileStamp struct{ Fingerprint string; Size int64; ModTime time.Time }` ; `type FileCache map[string]FileStamp` (clé : chemin) ; constantes `MaxFile = 1 << 20`, `MaxTail = 256 << 10` ; `func NewEnv(r Reader, cache FileCache, t *Throttle) *Env` ; méthodes `(*Env).Read(ctx, path) ([]byte, error)`, `Tail(ctx, path) ([]byte, error)`, `List(ctx, dir) ([]string, error)`, `Stat(ctx, path) (FileInfo, error)`, `Fingerprint(ctx, path) (fp string, info FileInfo, err error)` (« sha256:<hex> », incrémental : si `cache[path]` a même taille et même date non nulles, rend l'empreinte du cache sans lire), `Counters() (files, bytes int64)`.
- Produces (dans `throttle.go`) : `type Clock interface{ Now() time.Time; Sleep(ctx context.Context, d time.Duration) error }` ; `func RealClock() Clock` ; `func NewThrottle(filesPerSec, bytesPerSec int, c Clock) *Throttle` ; `(*Throttle).WaitFile(ctx) error`, `WaitBytes(ctx, n int) error` ; un `*Throttle` nil ne limite rien.
- Produces (dans `memreader.go`, utilitaire de test exporté) : `type MemReader` avec `NewMemReader(files map[string]string) *MemReader`, `(*MemReader).SetMod(path string, t time.Time)`, champs `Reads []string`, `Lists []string`, `StatCalls int` ; les dossiers se déduisent des chemins ; `List` d'un dossier absent renvoie `ErrNotExist`.

- [ ] **Step 1: Write the failing tests**

`throttle_test.go` : `TestThrottleFilesPerSecond` (horloge simulée dont `Sleep` avance l'heure ; 100 `WaitFile` à 50/s : l'heure simulée avance d'au moins 1,9 s et d'au plus 2,1 s ; la première attente est immédiate), `TestThrottleBytesPerSecond` (`WaitBytes(ctx, 5<<20)` deux fois à 5 Mio/s : au moins 1 s simulée), `TestThrottleNilIsFree`, `TestThrottleStopsOnCancel` (contexte annulé : `Sleep` renvoie l'erreur du contexte).
`env_test.go` : `TestEnvReadBounded` (`MemReader` avec un fichier de `MaxFile+1` octets : `ErrTooLarge`, et `Counters()` ne dépasse pas `MaxFile+1` octets), `TestEnvFingerprintIncremental` (premier appel lit et rend `sha256:…` ; avec un cache portant même taille et même date, `Reads` reste vide ; avec une date différente, le fichier est relu), `TestEnvFingerprintUnknownModTimeAlwaysReads` (date nulle : jamais de cache), `TestEnvTailFallback` (`Tail` non supporté + fichier ≤ `MaxFile` : lu en entier ; fichier plus gros : `ErrTooLarge`), `TestEnvListOneLevel` (`List("/etc/cron.d")` ne rend que les noms directs).

- [ ] **Step 2: Run to verify failure**

Run: `go test ./internal/intrusion/ -v`
Expected: FAIL (paquet vide, symboles non définis).

- [ ] **Step 3: Implement** les types, `Env`, `Throttle` (seau à jetons : un fichier ou un octet coûte un jeton, un jeton par fichier/octet rendu au rythme fixé ; l'attente passe par `Clock.Sleep`) et `MemReader` selon les signatures ci-dessus. `Env.Read` enchaîne `WaitFile`, `Reader.Read(max=MaxFile)`, `WaitBytes(len)`, puis compte. Empreinte : SHA-256 en flux.

- [ ] **Step 4: Run to verify pass**

Run: `go test ./internal/intrusion/ -v && go vet ./internal/intrusion/`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/intrusion
git commit -m "Intrusions : noyau du moteur (lecteur, environnement borné, limiteur de débit)"
```

---

### Task 2: Exécution des contrôles : budget de temps, contrôles impossibles

**Files:**
- Create: `internal/intrusion/run.go`
- Test: `internal/intrusion/run_test.go`

**Interfaces:**
- Consumes: `Check`, `Env`, `Clock` (tâche 1). `Env` expose `Clock() Clock` (la fournir ici si absent : `NewEnv` garde l'horloge du limiteur, `RealClock()` si le limiteur est nil).
- Produces: `type Result struct{ Observations []Observation; Ran []string; Removal map[string]bool; Unreadable map[string]string; Skipped []string; Incomplete bool; Files, Bytes int64; Elapsed time.Duration }` ; `func Run(ctx context.Context, checks []Check, e *Env, budget time.Duration) Result`. `Ran` : identifiants des contrôles terminés ; `Removal[id]` : copie de `Check.Removal` pour chaque contrôle terminé.

- [ ] **Step 1: Write the failing tests**
  - `TestRunSequentialAndCounts` : trois contrôles, un seul s'exécute à la fois (compteur atomique de contrôles actifs, maximum 1) ; `Ran` dans l'ordre.
  - `TestRunUnreadableIsNotClean` : un contrôle qui rend `fmt.Errorf("x: %w", ErrUnreadable)` est dans `Unreadable`, absent de `Ran`, et ses observations éventuelles sont ignorées.
  - `TestRunBudgetStopsAndMarksIncomplete` : horloge simulée ; le premier contrôle avance l'horloge de 11 min ; le second n'est pas lancé : `Skipped == ["b"]`, `Incomplete == true`.
  - `TestRunRecoversFromPanic` : un contrôle qui panique finit dans `Unreadable` avec un message, les suivants s'exécutent.
  - `TestRunCanceledContext` : contexte annulé avant le début : tout est `Skipped`.

- [ ] **Step 2: Run to verify failure** — `go test ./internal/intrusion/ -run Run -v` ; Expected: FAIL.
- [ ] **Step 3: Implement `Run`** : boucle séquentielle, vérification du budget et du contexte avant chaque contrôle, `recover` autour de chaque contrôle, erreur quelconque = contrôle impossible (le message ne contient jamais le contenu d'un fichier).
- [ ] **Step 4: Run to verify pass** — `go test ./internal/intrusion/ -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/intrusion
git commit -m "Intrusions : exécution séquentielle des contrôles avec budget de temps"
```

---

### Task 3: Lecteur local, priorité basse du fil

**Files:**
- Create: `internal/intrusion/local.go`, `internal/intrusion/lowprio_linux.go`, `internal/intrusion/lowprio_other.go`
- Test: `internal/intrusion/local_test.go`, `internal/intrusion/lowprio_linux_test.go`

**Interfaces:**
- Consumes: `Reader` et ses erreurs (tâche 1).
- Produces: `type LocalReader struct{ Root string }` implémentant `Reader` (chemins relatifs à `Root`, jamais en dehors : un chemin qui remonte par `..` renvoie `ErrNotExist`) ; `func LowPriority() (release func())` : verrouille le fil (`runtime.LockOSThread`) et, sous Linux, fixe sa priorité à 19 (`syscall.Setpriority(PRIO_PROCESS, 0, 19)`) ; `release` ne rend **pas** le fil : le fil verrouillé se termine avec sa goroutine, ce qui évite de laisser un fil à basse priorité dans le pool ; `func ThreadCPU() time.Duration` (Linux : `getrusage(RUSAGE_THREAD)` ; ailleurs : 0).

- [ ] **Step 1: Write the failing tests** : `TestLocalReader` (`t.TempDir()` : `Read` rend le contenu, `ErrTooLarge` au-delà de `max`, sans lire plus de `max+1` octets ; `Tail` rend la fin ; `List` rend les noms triés d'un niveau ; `Stat` rend taille, date, `IsDir` ; chemin `../x` : `ErrNotExist`) ; `lowprio_linux_test.go` : dans une goroutine dédiée, `LowPriority()` puis `syscall.Getpriority(PRIO_PROCESS, 0)` vaut 1 (l'appel Linux brut rend `20 - nice`, donc nice 19) ; `ThreadCPU()` augmente après une boucle de calcul.
- [ ] **Step 2: Run to verify failure** — `go test ./internal/intrusion/ -run 'Local|LowPrio|ThreadCPU' -v` ; Expected: FAIL.
- [ ] **Step 3: Implement.** `LocalReader.Read` ouvre le fichier et lit `max+1` octets au plus. Repli documenté dans le code si `Setpriority` échoue : ignorer l'erreur (le contrôle reste borné par le limiteur).
- [ ] **Step 4: Run to verify pass** — `go test ./internal/intrusion/ -v` ; Expected: PASS (le test Linux est ignoré ailleurs).
- [ ] **Step 5: Commit**

```bash
git add internal/intrusion
git commit -m "Intrusions : lecteur local borné et priorité CPU basse du fil"
```

---

### Task 4: Client Incus : taille et date, listage, lecture bornée

**Files:**
- Modify: `internal/incus/incus.go` (à côté de `ReadFile`, ligne ~120)
- Create: `internal/collector/intrusion_incus.go`
- Test: `internal/incus/incus_test.go`, `internal/collector/intrusion_incus_test.go`

**Interfaces:**
- Produces (`internal/incus`) : `type FileStat struct{ Size int64; ModTime time.Time; Type string }` (`Size = -1` si inconnue, `Type` : `file`, `directory`, `symlink`) ; `var ErrTooLarge = errors.New("fichier trop gros")` ; `(*Client).StatFile(ctx, in Instance, path string) (FileStat, error)` : requête `HEAD` sur `/1.0/instances/<nom>/files?path=&project=`, lit `X-Incus-modified`, `X-Incus-type` et `Content-Length` ; `(*Client).ListDir(ctx, in, path) ([]string, error)` : `GET` du dossier, réponse `{"metadata":["a","b"]}` ; `(*Client).ReadFileMax(ctx, in, path string, max int64) ([]byte, error)` : lit au plus `max+1` octets puis ferme la connexion, `ErrTooLarge` au-delà.
- Produces (`internal/collector`) : `type IncusFiles interface{ StatFile(...) (incus.FileStat, error); ListDir(...) ([]string, error); ReadFileMax(...) ([]byte, error) }` ; `type IncusReader struct{ API IncusFiles; In incus.Instance }` implémentant `intrusion.Reader` (`ErrNotExist` pour un 404, `Tail` : `intrusion.ErrUnsupported`, `Stat` : `Size<0` et date nulle tolérées).
- **Hypothèse à valider sur l'hôte réel** (noter le résultat dans le ledger) : que `HEAD` donne bien ces en-têtes. Sans `Content-Length`, `Size = -1` : l'incrémental retombe sur la lecture bornée et les journaux de taille inconnue sont « impossibles ».

- [ ] **Step 1: Write the failing tests** (même technique que `TestClientOverUnixSocket` : socket Unix + `http.ServeMux`) : `TestStatFileHeaders` (HEAD avec `X-Incus-modified`, `X-Incus-type: file`, `Content-Length: 120` → `Size 120`, date lue, type), `TestStatFileWithoutLength` (`Size == -1`), `TestListDir`, `TestReadFileMaxTooLarge` (serveur qui envoie 3 Mio : `ErrTooLarge` et le serveur voit la connexion fermée avant la fin : le client n'a pas lu plus de `max+1`), `TestIncusReaderNotFound` (404 → `intrusion.ErrNotExist`), `TestIncusReaderTailUnsupported`.
- [ ] **Step 2: Run to verify failure** — `go test ./internal/incus ./internal/collector -run 'StatFile|ListDir|ReadFileMax|IncusReader' -v` ; Expected: FAIL.
- [ ] **Step 3: Implement.** Réutiliser `c.http` et la construction d'URL de `get` ; ne pas modifier `get` ni `ReadFile` (lecture de 256 Mio plafonnée), qui servent à l'inventaire.
- [ ] **Step 4: Run to verify pass** — mêmes commandes ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/incus internal/collector/intrusion_incus.go internal/collector/intrusion_incus_test.go
git commit -m "Incus : taille, listage et lecture bornée des fichiers d'une instance"
```

---

### Task 5: Store : références, signaux, passages

**Files:**
- Create: `internal/store/intrusion.go`
- Modify: `internal/store/store.go` (ajouter `intrusionSchema` à l'`Exec` de `Open`, ligne ~162)
- Test: `internal/store/intrusion_test.go`

**Interfaces:**
- Produces :
  - `type IntrusionObs struct{ Check, Key, Kind, Severity, Title, Detail, Fingerprint, Path string; Size int64; ModTime time.Time }` (`Kind` : `"rule"` ou `"state"`).
  - `type IntrusionSignal struct{ ID int64; Node, Check, Key, Change, Severity, Title, Detail, Status, StatusNote string; FirstSeen, LastSeen time.Time; Closed bool }` (`Change` : `rule`, `added`, `modified`, `removed`).
  - `type IntrusionRun struct{ Node string; StartedAt, FinishedAt time.Time; OK, Incomplete bool; Unreadable map[string]string; Skipped []string; Files, Bytes, CPUms int64; Message string }`.
  - `type IntrusionNode struct{ Node string; LastRun *IntrusionRun; Baseline, Validated bool; Pending int }` (`Validated` : au moins une ligne et aucune en attente).
  - `type BaselineEntry struct{ Check, Key, Fingerprint, Path string; Validated bool }`.
  - `(*Store).RecordIntrusion(ctx, node string, ran map[string]bool, obs []IntrusionObs, now time.Time) (fresh []IntrusionSignal, err error)` : `ran[id]` présent = contrôle terminé, valeur = « la disparition d'une clé est un changement ».
  - `(*Store).SaveIntrusionRun(ctx, IntrusionRun) error` ; `(*Store).IntrusionNodes(ctx) ([]IntrusionNode, error)` ; `(*Store).IntrusionSignals(ctx, node string, includeClosed bool) ([]IntrusionSignal, error)` (node vide : toutes) ; `(*Store).PendingBaseline(ctx, node string) ([]BaselineEntry, error)` ; `(*Store).ValidateIntrusionBaseline(ctx, node string, now time.Time) error` ; `(*Store).TriageIntrusion(ctx, id int64, status, note string, now time.Time) error` ; `(*Store).IntrusionFileCache(ctx, node string) (map[string]FileStamp, error)` avec `type FileStamp struct{ Fingerprint string; Size int64; ModTime time.Time }` (clé : `Path`, seulement les lignes validées).
- Règles de `RecordIntrusion`, par contrôle présent dans `ran` :
  - observations `rule` : signal `Change="rule"`, ouvert s'il n'existe pas ou s'il était clos (nouvelle apparition : `fresh`) ; un signal `rule` absent de ce passage est clos ;
  - observations `state`, aucune ligne de référence pour (nœud, contrôle) : toutes insérées **en attente** (`validated_at` nul), aucun signal ; tant que des lignes de ce contrôle sont en attente, de nouvelles observations s'ajoutent en attente et les empreintes changées des lignes en attente sont mises à jour, sans signal ;
  - lignes validées : clé nouvelle → signal `added` ; empreinte différente → `modified` ; clé absente et `ran[id]` vrai → `removed` (gravité `moyenne`) ; retour à l'empreinte de la référence → signal clos ;
  - un contrôle absent de `ran` n'ouvre ni ne ferme rien.
- `TriageIntrusion` : `accepted` sur un signal d'état fusionne dans la référence (ajout validé, empreinte mise à jour, ligne supprimée pour `removed`) et clôt ; sur un signal `rule` : statut seul. `false_positive`, `in_progress`, `open` : statut seul. Un statut inconnu : `ErrInvalid`.

- [ ] **Step 1: Write the failing tests** (`openTest(t)`, horloge passée en paramètre) :
  - `TestFirstRunBaselinePendingNoSignals` ; `TestRuleSignalFiresWithoutBaseline` (un `rule` au premier passage : signal `fresh`, la référence reste en attente : couvre le Review Focus « implant déjà présent ») ;
  - `TestValidateThenAddedModifiedRemoved` (après `ValidateIntrusionBaseline` : une clé de plus → `added`, une empreinte changée → `modified`, une clé en moins avec `ran[id]=true` → `removed`, avec `ran[id]=false` → rien) ;
  - `TestUnreadableCheckChangesNothing` (contrôle absent de `ran` : un signal ouvert reste ouvert, aucun `removed`) ; `TestSignalClosesWhenBackToBaseline` ; `TestRuleReappearsReopens` (clos puis revenu : `fresh` de nouveau) ;
  - `TestAcceptMergesIntoBaseline` (accepter un `added` : le passage suivant ne le signale plus ; accepter un `removed` : la ligne disparaît) ; `TestTriageInvalidStatus` ;
  - `TestNodesReportPendingAndValidated` ; `TestFileCacheOnlyValidated` ; `TestRunsKeepLastPerNode`.
- [ ] **Step 2: Run to verify failure** — `go test ./internal/store -run Intrusion -v` ; Expected: FAIL.
- [ ] **Step 3: Implement.** Tables : `intrusion_baselines(node, check_id, key, fingerprint NOT NULL, path, size, mtime, first_seen, validated_at, PRIMARY KEY(node, check_id, key))`, `intrusion_signals(id, node, check_id, key, change, severity, title, detail, status DEFAULT 'open', status_note DEFAULT '', first_seen, last_seen, closed_at, UNIQUE(node, check_id, key, change))`, `intrusion_runs(node PRIMARY KEY, started_at, finished_at, ok, incomplete, unreadable JSON, skipped JSON, files, bytes, cpu_ms, message)` (un passage par nœud, le dernier). Chaque méthode d'écriture se fait dans une transaction ; `RecordIntrusion` appelle `InvalidateReadCache`.
- [ ] **Step 4: Run to verify pass** — `go test ./internal/store -v` ; Expected: PASS (le reste de la suite du paquet inclus).
- [ ] **Step 5: Commit**

```bash
git add internal/store
git commit -m "Intrusions : références, signaux et passages dans le store"
```

---

### Task 6: Contrôles « comptes » et « persistance »

**Files:**
- Create: `internal/intrusion/checks_accounts.go`, `internal/intrusion/checks_persist.go`, `internal/intrusion/checks.go` (`func Stage1() []Check`)
- Test: `internal/intrusion/checks_accounts_test.go`, `internal/intrusion/checks_persist_test.go`

**Interfaces:**
- Consumes: `Env`, `Observation`, `MemReader` (tâche 1).
- Produces : `func Stage1() []Check` (l'ordre : `comptes`, `sudoers`, `preload`, `cles-ssh`, `cron`, `systemd`, `demarrage`, `ports`, `connexions-ssh`) ; les contrôles de cette tâche sont `CheckAccounts`, `CheckSudoers`, `CheckPreload`, `CheckSSHKeys`, `CheckCron`, `CheckSystemd`, `CheckStartup` (variables `Check`). `Removal` vrai pour tous.
- Règles (lire `/etc/passwd` et `/etc/shadow` ; `ErrNotExist` sur `/etc/passwd` = `ErrUnreadable`) :
  - **`comptes`** : `rule` `uid0:<nom>` (`critique`) pour tout compte UID 0 autre que `root` ; `rule` `shell:<nom>` (`haute`) pour un compte d'UID < 1000, autre que `root`, dont le shell n'est pas `nologin`, `false`, `sync`, `halt`, `shutdown` ; `rule` `emptypw:<nom>` (`critique`) si le champ du mot de passe est vide dans `shadow` ; `rule` `syspw:<nom>` (`haute`) si un compte d'UID < 1000 autre que `root` a un mot de passe défini (champ commençant par `$`) ; `state` `user:<nom>` (empreinte de `uid:gid:home:shell`) et `group:<nom>` (empreinte de `gid:membres triés`). `Detail` ne contient jamais le champ du mot de passe.
  - **`sudoers`** : `state` `sudoers:<chemin>` par `Fingerprint` pour `/etc/sudoers` et chaque fichier de `/etc/sudoers.d` ; `Path` renseigné.
  - **`preload`** : `rule` `preload` (`critique`) si `/etc/ld.so.preload` existe avec au moins une ligne non vide et non commentée.
  - **`cles-ssh`** : pour chaque compte de `passwd` dont le dossier personnel est `/root` ou sous `/home`, ou dont l'UID < 1000 (compte de service) : lire `<home>/.ssh/authorized_keys` et `authorized_keys2` ; chaque ligne valide (`[options] type base64 [commentaire]`) devient `state` `key:<compte>:<SHA256:…>` (empreinte = SHA-256 du blob décodé, encodé en base64 sans remplissage, préfixée `SHA256:`) ; `Detail` : compte, type, « commande forcée » si les options contiennent `command=`, commentaire tronqué à 60 caractères ; **si le compte est un compte de service (UID < 1000, hors `root`)** l'observation est une `rule` `haute`. Réordonner ou commenter des lignes ne change rien ; une ligne illisible est ignorée sans erreur.
  - **`cron`** : `state` `cron:<chemin>` (`Fingerprint`) pour `/etc/crontab` et les fichiers de `/etc/cron.d`, `cron.hourly`, `cron.daily`, `cron.weekly`, `cron.monthly`, `/var/spool/cron/crontabs` ; `rule` `cronexec:<chemin>` (`haute`) si une ligne exécute un chemin sous `/tmp/`, `/dev/shm/`, `/var/tmp/` ou sous un dossier caché (`/.xxx/`).
  - **`systemd`** : `state` `unit:<nom>` pour les `.service` et `.timer` de `/etc/systemd/system` (un niveau) ; `rule` `unitexec:<nom>` (`haute`) si un `ExecStart=` vise un chemin des mêmes dossiers suspects.
  - **`demarrage`** : `state` pour `/etc/rc.local`, `/etc/ssh/sshd_config`, `/etc/ld.so.conf` et chaque fichier de `/etc/profile.d`, `/etc/ld.so.conf.d`, `/etc/pam.d`, `/etc/ssh/sshd_config.d` ; un fichier absent est ignoré, un dossier absent aussi.
  - Les listes de dossiers sont **fermées** : aucun contrôle ne liste `/`, `/home`, `/usr` ni ne descend dans un sous-dossier.

- [ ] **Step 1: Write the failing tests** avec `MemReader` (un fichier `shadow` contenant `alice:$6$SECRETHASH:…`) : `TestAccountsUID0Rule`, `TestAccountsServiceShellRule`, `TestAccountsEmptyPasswordRule`, `TestAccountsNeverLeakHash` (le texte `SECRETHASH` n'apparaît dans aucun champ de aucune observation), `TestAccountsPasswdMissingIsUnreadable` (`errors.Is(err, ErrUnreadable)`), `TestPreloadRule`, `TestSSHKeysFingerprintAndForcedCommand`, `TestSSHKeysOrderIndependent` (même ensemble de clés dans un autre ordre : mêmes clés d'observation), `TestSSHKeysServiceAccountIsRule`, `TestCronSuspiciousPathRule` (`* * * * * root /tmp/.x/run.sh`), `TestSystemdExecStartRule`, `TestStartupFilesIgnoreMissing`, `TestStage1NeverListsRoot` (exécuter tous les contrôles de la tâche sur un `MemReader` riche : `Lists` ne contient que des dossiers de la liste fermée, aucun `/`, `/home`, `/usr`).
- [ ] **Step 2: Run to verify failure** — `go test ./internal/intrusion -run 'Accounts|Preload|SSHKeys|Cron|Systemd|Startup|Stage1' -v` ; Expected: FAIL.
- [ ] **Step 3: Implement** les contrôles ; une fonction utilitaire `suspiciousExecPath(cmd string) bool` partagée entre `cron` et `systemd`.
- [ ] **Step 4: Run to verify pass** — `go test ./internal/intrusion -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/intrusion
git commit -m "Intrusions : contrôles des comptes, clés SSH, tâches planifiées et démarrage"
```

---

### Task 7: Contrôles « ports » et « connexions SSH »

**Files:**
- Create: `internal/intrusion/checks_net.go`
- Test: `internal/intrusion/checks_net_test.go`

**Interfaces:**
- Consumes: `Env` (`Read`, `Tail`) ; ajoute `CheckPorts` et `CheckSSHLogins` à `Stage1()` (`Removal` **faux** pour les deux : un port qui se ferme ou une adresse qui sort du journal n'est pas un signal).
- Règles :
  - **`ports`** : lire `/proc/net/tcp`, `tcp6`, `udp`, `udp6` ; écoute TCP = état `0A`, écoute UDP = état `07` ; `state` `tcp:<ip>:<port>` / `udp:<ip>:<port>` (adresse décodée de l'hexadécimal petit-boutiste, IPv4 et IPv6), `Fingerprint` = la clé ; `Detail` : « en écoute sur <ip>:<port> » (pas de nom de processus). Un des quatre fichiers absent : ignoré ; les quatre absents : `ErrUnreadable`.
  - **`connexions-ssh`** : `Tail("/var/log/auth.log")` ; pour chaque ligne `Accepted <méthode> for <compte> from <ip> port <n>` : `state` `ssh:<compte>@<ip>` (`Fingerprint` = la clé) ; `rule` `sshroot:<ip>` (`haute`) si compte `root` avec méthode `password` ou `keyboard-interactive/pam`. Journal absent : `ErrUnreadable` (« journal absent : journald seul ? ») ; `ErrTooLarge` ou `ErrUnsupported` sans repli possible : `ErrUnreadable` avec le motif. Les lignes invalides sont ignorées ; une adresse n'est jamais journalisée en clair dans les erreurs.

- [ ] **Step 1: Write the failing tests** : `TestPortsParsesTCPAndUDP` (contenu `/proc/net/tcp` réel de test : une ligne `0A` sur `0.0.0.0:22` → clé `tcp:0.0.0.0:22` ; une connexion établie `01` ignorée ; `tcp6` `::` port 6443), `TestPortsAllMissingUnreadable`, `TestSSHLoginsParse` (deux `Accepted publickey`, une ligne `Failed password` ignorée), `TestSSHRootPasswordRule`, `TestSSHLogMissingUnreadable`, `TestSSHLogTooBigUnreadable` (`MemReader` sans `Tail`, fichier de 5 Mio : `ErrUnreadable`, et `Counters()` ≤ `MaxFile`).
- [ ] **Step 2: Run to verify failure** — `go test ./internal/intrusion -run 'Ports|SSHLogins|SSHLog|SSHRoot' -v` ; Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run to verify pass** — `go test ./internal/intrusion -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/intrusion
git commit -m "Intrusions : contrôles des ports en écoute et des connexions SSH"
```

---

### Task 8: Réglages et configuration

**Files:**
- Modify: `internal/config/config.go` (champs et valeurs par défaut), `internal/settings/settings.go` (`Fields`, `Effective`, `valueOf`, `Validate`), `cmd/argonis/main.go` (`reloader`)
- Test: `internal/settings/settings_test.go`

**Interfaces:**
- Produces : `config.Config` gagne `IntrusionEvery time.Duration` (0 = désactivé), `IntrusionHour int` (0 à 23), `IntrusionAlertMin string` (`critique`, `haute` ou `moyenne`) ; défauts `24h`, `3`, `haute`. Champs de `settings.Fields` (groupe `GroupScan`) : `intrusion.interval` (Text ; `off` ou durée ≥ 1 h), `intrusion.hour` (Text ; entier 0 à 23), `intrusion.alert_min` (Select `critique`, `haute`, `moyenne`). Le `reloader` copie les trois sur le collecteur (`c.IntrusionEvery`, `c.IntrusionHour`, `c.IntrusionAlertMin`, champs ajoutés à la tâche 9).

- [ ] **Step 1: Write the failing tests** : `TestEffectiveIntrusionDefaults` (`Effective(config.Config{…défauts}, nil)` garde 24 h, 3, `haute`), `TestEffectiveIntrusionOff` (`"off"` : `IntrusionEvery == 0`, `valueOf` rend `off`), `TestValidateIntrusion` (refuse `30m`, `25`, `-1`, `abc`, `urgent` ; accepte `off`, `24h`, `0`, `23`, `moyenne`).
- [ ] **Step 2: Run to verify failure** — `go test ./internal/settings -run Intrusion -v` ; Expected: FAIL.
- [ ] **Step 3: Implement.** Libellés en français ; l'aide de `intrusion.interval` dit que le contrôle est lent et sobre par conception et que `off` le coupe.
- [ ] **Step 4: Run to verify pass** — `go test ./internal/settings ./cmd/... -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/config internal/settings cmd/argonis
git commit -m "Réglages des contrôles d'intrusion (intervalle, heure, seuil d'alerte)"
```

---

### Task 9: Surveillant du collecteur : planification, passage, alertes

**Files:**
- Create: `internal/collector/intrusion.go`
- Modify: `internal/collector/collector.go` (champs, démarrage dans `Loop`), `internal/collector/incus.go` (implémenter la source de lecteurs), `internal/store/meta.go` (`MetaIntrusionRequest = "intrusion_request"`)
- Test: `internal/collector/intrusion_test.go`

**Interfaces:**
- Consumes: tâches 1 à 8.
- Produces :
  - champs de `Collector` : `IntrusionEvery time.Duration`, `IntrusionHour int`, `IntrusionAlertMin string`, `IntrusionChecks []intrusion.Check` (défaut : `intrusion.Stage1()`), `IntrusionBudget time.Duration` (défaut 10 min), `IntrusionRate struct{ FilesPerSec, BytesPerSec int }` (défaut 50 et `5<<20`) ;
  - `type IntrusionTarget struct{ Node string; Reader intrusion.Reader }` ; `type IntrusionSource interface{ IntrusionTargets(ctx context.Context, host string) ([]IntrusionTarget, []string, error) }` (les chaînes sont des avertissements) ; `Collector.IntrusionSources []IntrusionSource` ; la cible de l'hôte local est ajoutée par le surveillant : `{Node: c.NodeName(), Reader: intrusion.LocalReader{Root: c.HostRoot}}` ; `*IncusSource` implémente `IntrusionSource` avec `IncusReader` pour chaque instance en cours d'exécution ;
  - `func intrusionDue(now, last time.Time, every time.Duration, hour int) bool` : vrai si `every > 0` et (jamais lancé, ou `now.Sub(last) >= every` et `now.Hour() >= hour` le jour du passage, ou `now.Sub(last) >= every + every/2`) ; **un seul passage par jour civil de `now`** ;
  - `func (c *Collector) startIntrusion(ctx context.Context)` appelé à chaque tour de `Loop` (dix secondes) : prend `meta.intrusion_request` (`TakeMeta`), décide, et lance **une seule** goroutine à la fois (`atomic.Bool`), qui appelle `intrusion.LowPriority()`, traite les cibles **une à une**, et pour chacune : construit `Env` (cache = `IntrusionFileCache`, limiteur réel), `intrusion.Run`, `RecordIntrusion`, `SaveIntrusionRun` (temps CPU = `ThreadCPU` avant/après), puis alerte via `Notifier.Broadcast` les `fresh` dont la gravité atteint `IntrusionAlertMin`, au format `notify.Event{Tag:"INTRUSION", Subject: node, Summary:"[<gravité>] <titre>", Link: <dashboard>/intrusions, Status:"ouvert", Urgent: gravité critique}`.
  - Une cible dont la lecture échoue entièrement (instance arrêtée, API Incus en erreur) : un passage enregistré avec `OK=false` et `Message`, **aucun** signal créé ou fermé.

- [ ] **Step 1: Write the failing tests** :
  - `TestIntrusionDue` (table : jamais lancé → vrai ; il y a 10 h → faux ; il y a 25 h et 02:00 → faux ; il y a 25 h et 03:30 → vrai ; il y a 37 h et 01:00 → vrai (rattrapage) ; déjà lancé aujourd'hui → faux ; `every == 0` → faux ; autour de minuit : dernier passage la veille 23:50, maintenant 03:05, `every=24h` → faux (moins de 24 h) ; maintenant 23:55 le lendemain de nouveau faux avant 03:00) ;
  - `TestIntrusionRunOncePerRequest` (deux appels de `startIntrusion` rapprochés avec une cible lente : une seule exécution, jamais deux passages simultanés) ;
  - `TestIntrusionPassStoresRunAndSignals` (cible `MemReader` avec un compte UID 0 en plus : un signal ouvert, un `fresh` alerté au bon format, passage enregistré avec `Files > 0`) ;
  - `TestIntrusionUnreachableTargetCreatesNothing` ;
  - `TestIntrusionAlertThreshold` (seuil `critique` : une règle `haute` n'alerte pas mais reste visible) ;
  - `TestIntrusionOneTargetAtATime` (compteur de lecteurs actifs ≤ 1) ;
  - `TestIncusSourceIntrusionTargets` (instances `Running` seulement).
- [ ] **Step 2: Run to verify failure** — `go test ./internal/collector -run Intrusion -v` ; Expected: FAIL.
- [ ] **Step 3: Implement**, en suivant le modèle de `internal/collector/bumps.go` ; `Loop` n'attend jamais la goroutine ; à l'arrêt (`ctx` annulé) le passage s'interrompt proprement et enregistre `Incomplete`.
- [ ] **Step 4: Run to verify pass** — `go test ./internal/collector ./internal/store ./internal/intrusion -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/collector internal/store/meta.go
git commit -m "Collecteur : contrôles d'intrusion quotidiens, un à la fois, à basse priorité"
```

---

### Task 10: Dashboard : page « Intrusions »

**Files:**
- Create: `internal/web/intrusion.go`, `internal/web/templates/intrusions.html`
- Modify: `internal/web/web.go` (routes, ligne ~118), `internal/web/templates/layout.html` (onglet)
- Test: `internal/web/intrusion_test.go`

**Interfaces:**
- Consumes: méthodes du store (tâche 5).
- Produces : routes `GET /intrusions`, `POST /intrusions/check` (dépose `meta.intrusion_request`), `POST /intrusions/validate` (champ `node` : `ValidateIntrusionBaseline`), `POST /intrusions/triage` (champs `id`, `status`, `note` : `TriageIntrusion`) ; tous les POST exigent `HX-Request`. `type intrusionData struct{ Tab, Version string; Nodes []store.IntrusionNode; Signals []store.IntrusionSignal; Pending map[string][]store.BaselineEntry; Closed bool }`. La page montre, par machine : dernier contrôle (date, durée, fichiers, octets, temps CPU), « référence à valider » avec la liste complète des éléments en attente et le bouton « Valider cette référence », contrôles impossibles et sautés (avec leur motif), badge « incomplet » ; puis les signaux ouverts (gravité, titre, détail, depuis quand) avec suivi (en cours, risque accepté, faux positif) ; encadré « Ce que ce contrôle ne voit pas ».

- [ ] **Step 1: Write the failing tests** (modèle de `bumps`/`triage_test.go`) : `TestIntrusionsPageShowsPendingBaseline`, `TestIntrusionsPageShowsUnreadable` (le motif s'affiche, jamais « rien à signaler » pour une machine sans passage réussi), `TestIntrusionsValidateRequiresHX` (403 sans l'en-tête), `TestIntrusionsValidateWrites` (la référence passe à validée), `TestIntrusionsCheckDepositsRequest`, `TestIntrusionsTriageAccepted`, `TestIntrusionsEscapesHTML` (un titre de signal `<script>` est échappé).
- [ ] **Step 2: Run to verify failure** — `go test ./internal/web -run Intrusion -v` ; Expected: FAIL.
- [ ] **Step 3: Implement** (gabarit parsé avec `layout.html` + `partials.html` ; aucun script ni style en ligne).
- [ ] **Step 4: Run to verify pass** — `go test ./internal/web -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/web
git commit -m "Dashboard : page Intrusions (références à valider, signaux, contrôles impossibles)"
```

---

### Task 11: API et outil MCP

**Files:**
- Create: `internal/remote/intrusion.go`, `internal/mcpserver/intrusion.go`
- Modify: `internal/remote/remote.go` (routes, ligne ~75), `internal/mcpserver/mcpserver.go` (outil, ligne ~54), `docs/api.md`
- Test: `internal/remote/intrusion_test.go`, `internal/mcpserver/intrusion_test.go`

**Interfaces:**
- Produces : `GET /api/v1/intrusion` → `{nodes[{node, last_run{at,duration_ms,ok,incomplete,files,bytes,cpu_ms,message}, baseline, validated, pending, unreadable{contrôle:motif}, skipped[]}], signals[{id,node,check,key,change,severity,title,detail,status,status_note,first_seen,last_seen,closed}]}` (`?node=`, `?closed=1`) ; `POST /api/v1/intrusion/validate` `{node}` ; `POST /api/v1/intrusion/triage` `{id,status,note}`. Outil MCP **en lecture seule** `argonis_intrusion` (mêmes données que le GET). **Choix assumé : aucun outil MCP ne valide une référence ni ne trie un signal** : valider une référence est un geste humain, un assistant ne doit pas pouvoir la valider à la place de l'utilisateur.

- [ ] **Step 1: Write the failing tests** : `TestAPIIntrusionShape` (champs additifs présents), `TestAPIIntrusionValidate` et `TestAPIIntrusionTriage` (session authentifiée requise : 401 sans), `TestAPIIntrusionTriageInvalidStatus` (400 `invalid_request`), `TestMCPIntrusionReadOnly` (annotation `ReadOnlyHint`, et aucun autre outil d'écriture d'intrusion déclaré), `TestMCPIntrusionOutput`.
- [ ] **Step 2: Run to verify failure** — `go test ./internal/remote ./internal/mcpserver -run Intrusion -v` ; Expected: FAIL.
- [ ] **Step 3: Implement** ; compléter `docs/api.md` (routes, champs, erreurs) et `Instructions` du MCP (une phrase sur `argonis_intrusion`).
- [ ] **Step 4: Run to verify pass** — `go test ./internal/remote ./internal/mcpserver -v` ; Expected: PASS.
- [ ] **Step 5: Commit**

```bash
git add internal/remote internal/mcpserver docs/api.md
git commit -m "API et MCP : état des contrôles d'intrusion, validation de la référence et suivi des signaux"
```

---

### Task 12: Documentation et vérification complète

**Files:**
- Modify: `README.md` (ligne du tableau « Ce qu'il fait », nouvelle section « Détecter une intrusion »), `docs/superpowers/specs/2026-12-16-detection-compromission-design.md` (statut)

- [ ] **Step 1: Documenter** dans le README : ce que les contrôles regardent (la liste de la conception, étape 1) ; le budget de performance et comment le régler (`intrusion.interval`, `intrusion.hour`, `intrusion.alert_min`) ; le déroulement du **premier passage** (référence à valider, règles absolues actives) ; la différence entre signal « changé depuis la référence » et règle absolue ; « contrôle impossible » ; **« Ce que ce contrôle ne voit pas »** (un attaquant root peut falsifier les fichiers d'une machine qu'il contrôle ; pas de processus ni d'intégrité des binaires avant l'étape 2 ; pas de contrôle dans les conteneurs : Falco et CrowdSec) ; la sobriété (un à la fois, basse priorité, heure creuse, passage mesuré dans la page).
- [ ] **Step 2: Vérifier toute la suite**

Run: `gofmt -l . && make vet && make test`
Expected: `gofmt -l` vide ; vet et tests PASS (`internal/inventory` `TestAnnotateGo` échoue déjà sur `main` avec Go 1.27.5 : le nommer, ne pas le corriger).
- [ ] **Step 3: Vérification de sobriété sur l'hôte réel** (hors tests, à consigner dans le ledger) : lancer un passage à la demande depuis la page, puis lire dans la page durée, fichiers, octets et temps CPU de chaque machine ; confirmer que la hypothèse `HEAD` de la tâche 4 tient (sinon noter la dégradation observée).
- [ ] **Step 4: Commit**

```bash
git add README.md docs
git commit -m "Docs : contrôles d'intrusion, budget de performance, limites"
```

---

## Self-review

- **Couverture de la conception (étape 1)** : moteur et `Reader` (tâches 1-3), API Incus à compléter (tâche 4), données (tâche 5), règles absolues et états (tâches 6-7), référence à valider et piège du premier passage (tâche 5 et 10), planification, rattrapage, demande à la demande, machine impossible (tâche 9), présentation dashboard, API, MCP, alertes (tâches 9-11), limites dans le README (tâche 12), **performance** : limiteur (1), budget (2), priorité (3), lecture bornée (1, 7), incrémental (1, 5), un à la fois (9), mesure affichée (5, 9, 10). Hors de ce plan, voulu : contrôles lourds de l'hôte (`dpkg --verify`, processus supprimés, SUID, modules) et reprise des alertes Falco/CrowdSec.
- **Écarts assumés avec la conception** : format d'alerte réutilisant `notify.Event` (tâche 9) ; aucun outil MCP d'écriture (tâche 11) ; le web écrit la validation et le suivi (comme le suivi des failles), pas les signaux.
- **Cohérence des noms** : `Observation`, `Check{ID, Removal, Run}`, `Env`, `Reader`, `FileStamp`/`FileCache` (moteur) ↔ `IntrusionObs`, `IntrusionSignal`, `IntrusionRun`, `IntrusionNode`, `BaselineEntry`, `RecordIntrusion(ran map[string]bool)` (store) ; `Result.Removal` (tâche 2) alimente `ran` (tâche 9) ; réglages `intrusion.interval|hour|alert_min` (tâche 8) ↔ champs `Collector.Intrusion*` (tâche 9).
- **Hypothèses à vérifier à l'exécution** (chacune nommée dans sa tâche) : en-têtes de `HEAD` sur les fichiers de VM (tâche 4) ; `Setpriority` sur un fil Go verrouillé (tâche 3, repli : ignorer l'erreur) ; présence de `/var/log/auth.log` dans les VM (tâche 7).
