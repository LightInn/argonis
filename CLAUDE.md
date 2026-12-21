# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Argonis : un binaire Go qui inventorie les paquets d'une machine, de ses conteneurs Docker et de ses pods Kubernetes (OSV-SCALIBR), les rapproche d'OSV.dev, puis classe les failles par priorité et pertinence. Le code, les commentaires, l'interface et la documentation sont **en français** : garder cette langue.

## Commandes

```sh
make test                                   # make unit puis make perf (environ 1 min 30)
make unit                                   # go test ./... (SCALIBR réel sur une image générée, budgets d'allocation)
make perf                                   # tools/perf/measure.sh : mesures réelles comparées aux budgets
make vet                                    # go vet ./...
make lint                                   # golangci-lint (.golangci.yml) : la CI échoue au moindre avertissement
gofmt -l .                                  # la CI échoue si cette liste n'est pas vide
go test ./internal/web -run TestSettings    # un seul test
make build                                  # binaire statique linux/amd64 (CGO_ENABLED=0)
go generate ./internal/web                  # après un nouveau nom lu par un gabarit (méthode ou champ) : table des méthodes
go generate ./internal/tmpl                 # après un changement de version de Go : recopie de text/template et html/template
```

Le client desktop est un workspace Rust séparé dans `desktop/` (`cargo test --profile fast`, `cargo clippy --all-targets -- -D warnings`, `bash tools/perf/check.sh` pour ses budgets, `cargo run -p argonis-desktop -- --demo`). Il consomme l'API de `docs/api.md` ; ne pas le modifier en travaillant sur le Go sauf pour le contrat d'API.

Release : Changesets (`docs/RELEASING.md`). Tout changement visible ajoute un changeset dans sa PR (`npm run change`, paquet `argonis` ou `argonis-desktop`) ; la PR « Versions à publier » monte les versions et écrit les journaux, sa fusion pose les tags `vX.Y.Z` / `desktop-vX.Y.Z` et lance `release.yml` / `desktop.yml`.

## Architecture

**Deux processus qui ne se parlent qu'à travers SQLite.** `argonis-collector` (root) lit l'hôte, Docker, Kubernetes, interroge OSV/Coolify/KEV/EPSS et écrit la base ; `argonis-web` (utilisateur sans privilèges, aussi API desktop et réception des secondaires) ne fait que lire, et dépose des *demandes* que le collecteur consomme dans sa boucle de 10 s : table `scan_requests`, et clés de la table `meta` (`update_request`, `notify_test_request`, `bump_*`…, voir `internal/store/meta.go`). Toute fonctionnalité qui doit agir en root suit ce schéma (le web écrit la demande, `collector.Loop` la prend avec `TakeMeta`).

Flux de données : `inventory` (SCALIBR) → `report` (format d'échange) → `store` (packages) → `osv` (correspondance, fiches) → `store.Findings` (une ligne par cible/paquet/faille). Les machines secondaires envoient leur inventaire au principal via `link` (TLS épinglé) → `ingest`.

**Connecteurs** : `internal/{docker,kube,coolify,incus}` sont des clients sans logique métier. Le paquet `collector` ne les voit que par des interfaces : `Runtime` (moteur de conteneurs : Docker ou Kubernetes), `CoolifyAPI` (métadonnées), `MachineSource` (machines en plus de l'hôte, ex. instances Incus, k3s compris). Les créer et choisir lesquels sont actifs se fait dans `cmd/argonis/connectors.go`. Un nouveau connecteur = un client + une implémentation d'interface + une ligne là.

**`store.Findings` est le cœur** : requête SQL, puis calcul en Go de la priorité (CVSS, KEV, EPSS, exposition, criticité), de la **pertinence** (`internal/relevance` : `relevant` / `unlikely` / `unused`, chaque raison étant `detected` ou `assumed`) et de la catégorie d'impact (`internal/impact`). Le tri, les filtres de pertinence et la limite se font en Go après la requête. Le bruit n'est jamais supprimé, seulement masqué avec sa raison. Un `Finding` partage par pointeur ses parties cible, faille et paquet (`FindingTarget`, `FindingVuln`, `FindingPackage`) avec les autres constats de l'instantané : ne jamais modifier leurs champs ; pour parcourir beaucoup de constats, `FindingRefs` évite de les copier. Les alertes (`notify`), l'API, le MCP et le dashboard passent tous par là ; ils filtrent sur `relevance.Relevant` par défaut, sauf l'API qui renvoie tout sans paramètre (rétro-compatibilité).

**Réglages** (`internal/settings`) : les variables `ARGONIS_*` (`internal/config`) sont les valeurs par défaut ; un réglage enregistré en base (`meta.settings`, JSON) les remplace. Les champs sont décrits une seule fois dans `settings.Fields` et le dashboard (`internal/web/settings.go`) comme l'API (`internal/remote/settings.go`) en tirent leurs formulaires. Le collecteur relit les réglages avant chaque tour (`reloader` dans `cmd/argonis/main.go`) et publie la vue effective dans `meta.settings_view`, car le web n'a pas accès à l'environnement du collecteur. Les secrets ne sortent jamais (ni HTML, ni API) ; les destinations d'alerte de la base **s'ajoutent** à `ARGONIS_WEBHOOKS`. Ajouter un réglage : une entrée dans `Fields` et son lien vers la configuration dans `bindings` (`internal/settings/bindings.go`, vérifié par `TestBindingsCoverFields`) ; une règle de validation propre va dans `keyValidators`.

**Dashboard** (`internal/web`) : HTML côté serveur + htmx, une page par onglet (`pages.go` : Vue d'ensemble, Projets, Failles ; `settings.go` ; `bumps.go`). Les gabarits sont dans `templates/` et chaque page est parsée avec `layout.html` + `partials.html` ; toute struct de données de page doit porter `Tab` et `Version` (le layout les lit). Les POST exigent l'en-tête `HX-Request` (garde CSRF). CSP stricte : pas de script ni de style en ligne.

**API desktop** (`internal/remote`) : listener TLS séparé, appairage par défi `age`, sessions Bearer. Les champs de réponse sont additifs uniquement ; tout changement de contrat se documente dans `docs/api.md`.

## Arborescence

Go à la racine (`go.mod`, `cmd/`, `internal/`), desktop Rust dans `desktop/`, déploiement dans `deploy/` (`deploy/systemd/` est un paquet Go : ses unités et `.env` sont embarqués par `go:embed`), documentation dans `docs/` (`api.md`, `design/atlas.md` la bible de design, `conception/` les specs et plans, `images/`). `install.sh` reste à la racine : son URL raw est publiée. À la racine, seulement ce que les outils y cherchent (`go.mod`, `Makefile`, `Dockerfile`, configurations de lint et de versions).

## Conventions du dépôt

- Les alertes ont le format `ARGONIS [score/10] #TAG - projet` / résumé / `lien (statut)` ; le test `TestAlertFormat` le verrouille.
- Pas de ligne d'attribution dans les messages de commit ni les descriptions de PR.
- Budgets de performance : chaque mesure a un budget qui échoue comme un test (octets par constat et alloués par calcul ou par page : `internal/store/budget_test.go`, `internal/web/budget_test.go` ; dépendances du binaire : `cmd/argonis/deps_test.go` ; taille, démarrage, mémoire et CPU au repos des processus réels : `tools/perf/budgets.env` ; desktop : `desktop/tools/perf/check.sh`). Un dépassement se corrige ; relever un budget se justifie dans le message de commit.
- Gabarits : `internal/web` rend ses pages avec `internal/tmpl`, une copie générée de `text/template` et `html/template` où une méthode appelée par un gabarit doit être inscrite d'avance (`internal/web/methods_gen.go`). Cela laisse l'éditeur de liens éliminer les méthodes inutilisées (5,8 Mo de binaire) ; ne jamais importer `html/template` ni `text/template` directement (`cmd/argonis/deps_test.go`). `TestTemplateMethodsUpToDate` et `TestForkMatchesGOROOT` disent quelle commande `go generate` relancer ; le binaire se construit avec `-tags grpcnotrace` (Makefile).
- Plusieurs sessions peuvent travailler dans le même dépôt : ne commiter que ses propres fichiers, ne pas toucher aux changements non commités des autres.
- Les tests qui construisent des cibles doivent tenir compte de l'origine (`store/origin.go`) : une cible sans dépôt git Coolify ni image « développée » est « utilisée telle quelle », donc ses failles sont rangées comme bruit.
