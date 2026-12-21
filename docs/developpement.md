# Développement

Le code, les commentaires, l'interface et la documentation sont en français. L'architecture et les conventions sont dans [CLAUDE.md](../CLAUDE.md).

```sh
make test     # make unit, puis make perf (environ 1 min 30)
make unit     # go test ./... : tests unitaires et d'intégration (SCALIBR réel sur une image générée), budgets d'allocation
make perf     # tools/perf/measure.sh : taille, démarrage, mémoire et CPU des vrais processus, comparés aux budgets
make lint     # golangci-lint (.golangci.yml)
make vet
make build    # binaire statique linux/amd64 ; make build-arm64 pour arm64
```

La CI (`.github/workflows/ci.yml`) lance, à chaque push sur `main` et chaque pull request : gofmt, vet, golangci-lint, les tests, les builds amd64 et arm64, les budgets de performance, la syntaxe de `install.sh` et `deploy/install.sh`, et `helm lint` du chart. Elle échoue au moindre avertissement.

Le client desktop est un workspace Rust séparé dans `desktop/` ([son README](../desktop/README.md)).

## Budgets de performance

Chaque mesure a un budget qui échoue comme un test :

- octets par constat et alloués par calcul ou par page : `internal/store/budget_test.go`, `internal/web/budget_test.go`, `internal/web/budget_work_test.go` (parc de travail : 20 machines, 600 cibles) ;
- dépendances du binaire : `cmd/argonis/deps_test.go` ;
- taille, démarrage, mémoire et CPU au repos des processus réels : `tools/perf/budgets.env` ;
- desktop : `desktop/tools/perf/check.sh`.

Un dépassement se corrige ; relever un budget se justifie dans le message de commit. Les mesures du dashboard sont dans [Performances](performances.md).

## Publier une version

Avec Changesets : un changement visible ajoute un fichier dans `.changeset/` (`npm run change`), et la fusion de la PR « Versions à publier » pose le tag et lance la release. Tout est dans [RELEASING.md](RELEASING.md). Le workflow `release.yml` teste, compile les binaires statiques amd64 et arm64, les archive avec `deploy/`, calcule `SHA256SUMS` et crée la release GitHub ; `install.sh` prend ensuite cette version automatiquement.

## Structure

```
cmd/argonis/          point d'entrée et sous-commandes
internal/inventory/   OSV-SCALIBR : hôte et images
internal/docker/      client Docker officiel (moby)
internal/kube/        API Kubernetes (cluster, nœud k3s…)
internal/incus/       API Incus
internal/proxmox/     API Proxmox VE
internal/coolify/     API Coolify et rattachement des conteneurs
internal/osv/         API OSV, sévérité, versions corrigées
internal/intel/       KEV, EPSS, NVD, fins de support, suivis Debian et Ubuntu
internal/relevance/   pertinence (bruit masqué avec sa raison)
internal/impact/      catégorie d'impact (#RCE, #LEAK…)
internal/store/       SQLite, constats, plan d'action, dossiers
internal/report/      format de l'inventaire d'une machine
internal/ingest/      enregistrement d'un inventaire et rattachement à Coolify
internal/link/        lien secondaire → principal (TLS épinglé, signatures)
internal/secondary/   mode secondaire
internal/collector/   orchestration et planification
internal/notify/      alertes et rapport de la semaine
internal/intrusion/   contrôle d'intrusion
internal/bump/        nouvelles versions dans les dépôts (à la Renovate)
internal/check/       argonis check (CI)
internal/settings/    réglages du dashboard et de l'API
internal/setup/       assistant d'installation
internal/remote/      API de l'application desktop (appairage, défi age, lecture)
internal/mcpserver/   serveur MCP (argonis mcp)
internal/web/         dashboard (gabarits, htmx embarqué)
deploy/systemd/       unités systemd et .env par défaut (embarqués dans le binaire)
deploy/install.sh     installation depuis l'archive de release ou les sources
deploy/{helm,flux,terraform,ansible}/   autres modes de déploiement
desktop/              application de bureau (workspace Rust)
docs/                 documentation, API, bible de design, notes de conception, captures
install.sh            installation en une ligne (URL publiée : reste à la racine)
```
