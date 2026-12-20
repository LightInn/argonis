# Argonis en CI et à l'export

Deux façons de sortir les résultats d'Argonis : `argonis check` analyse un projet dans une CI,
sans serveur ; `argonis export` (et le lien de la page Failles) donne les constats du serveur
en CSV ou en JSON.

## `argonis check`

```sh
argonis check [dossier]                    # dossier de projet (par défaut : le dossier courant)
argonis check --image app.tar              # image enregistrée par `docker save app:tag -o app.tar`
```

Même chaîne que le serveur, sur une base temporaire effacée à la fin : inventaire (lockfiles,
manifestes, binaires Go ; pour une image, paquets système compris), correspondance OSV, KEV et
EPSS, priorité, pertinence et gestes. Le projet est traité comme du code que vous développez :
chaque faille pertinente est un geste possible. `node_modules` et `.git` sont ignorés (le lockfile
fait foi, et lui seul sait quelles dépendances sont de développement).

| Option | Effet |
|---|---|
| `--min urgent\|haute\|moyenne` | seuil de priorité qui fait échouer (par défaut `moyenne`) |
| `--kev` | n'échouer que sur une faille exploitée en vrai (catalogue KEV de la CISA) ; sans `--min`, à toute priorité |
| `--exposed` | le projet déployé est joignable d'Internet : +10 de priorité, comme une cible qui publie un port |
| `--format text\|json\|sarif` | sortie (par défaut `text`) |
| `--output fichier` | écrire la sortie dans un fichier ; le résumé texte reste dans le journal |
| `--all` | lister aussi le bruit (JSON, SARIF) |
| `--name nom` | nom du projet affiché |

**Codes de sortie** : `0` aucune faille pertinente au-dessus du seuil, `3` au moins une, `1`
option invalide ou analyse impossible (OSV injoignable…).

**Seul le pertinent fait échouer.** Une faille rangée comme bruit (dépendance de développement,
code non lié dans le binaire Go, autre plateforme…) est comptée et listée avec `--all`, jamais
bloquante.

**Le seuil.** La priorité vaut CVSS × 4, +30 si exploitée (KEV), jusqu'à +20 selon EPSS, +10 si
exposée. Sans exploitation connue ni exposition, `moyenne` (≥ 30) échoue dès une CVSS de 7,5 ;
`haute` (≥ 50) demande une faille exploitée ou très probablement exploitable ; `urgent` (≥ 70)
une faille exploitée et grave, ou exposée.

**Sorties.** Le texte donne les gestes (« Mettre à jour lodash 4.17.20 → 4.17.21 », la commande),
pas une liste de CVE ; un `!` marque ceux qui corrigent une faille au-dessus du seuil, et les
failles bloquantes sans correctif publié sont nommées. Le JSON porte le verdict (`failed`,
`blocking`), les gestes (`actions`) et les constats (mêmes colonnes que l'export). Le SARIF
2.1.0 se charge dans GitHub code scanning : une règle par faille (avec `security-severity`), un
résultat par paquet touché, en `error` s'il est au-dessus du seuil, `warning` sinon, `note` pour
le bruit (avec `--all`).

Les sources se règlent comme sur le serveur : `ARGONIS_OSV_URL`, et `ARGONIS_KEV_URL=off` /
`ARGONIS_EPSS_URL=off` pour s'en passer (`--kev` exige KEV).

### GitHub Actions

Exemple complet : [`exemples/github-actions.yml`](exemples/github-actions.yml), à copier dans
`.github/workflows/argonis.yml`. Il analyse le dépôt à chaque push et chaque PR, publie le SARIF
dans l'onglet Security (même quand le seuil est dépassé) puis échoue si besoin. Pour une image,
construire puis `docker save` avant l'analyse (étape en commentaire dans l'exemple).

## Export

```sh
sudo -u argonis argonis export --format csv > failles.csv    # les failles pertinentes (comme la page Failles)
sudo -u argonis argonis export --format json --all           # tout : bruit et constats écartés compris
```

Sur le principal, base ouverte en lecture seule. Le dashboard propose le même export sous la liste
de la page Failles, et `/failles/export?format=csv|json` accepte les filtres de la page (`q`,
`severity`, `priority`, `kev=1`, `relevance=all`, `dismissed=1`…) ; `all=1` prend tout.

Une ligne par constat (une faille sur un paquet d'une cible) : priorité et niveau, pertinence et
raisons, faille et CVE, sévérité, CVSS, KEV, EPSS, impact, étape, statut de suivi, cible, machine,
projet, paquet, version, version corrigée, emplacements, première détection, résumé, lien OSV.

Dans le CSV, une cellule qui commencerait par `=`, `+`, `-`, `@`, une tabulation ou un retour
chariot est précédée d'une apostrophe : un nom de paquet ou un résumé d'avis venu de l'extérieur
ne s'exécute pas comme une formule à l'ouverture dans un tableur. Le JSON garde les valeurs
telles quelles.
