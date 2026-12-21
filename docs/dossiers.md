# Dossiers et étiquettes

Pour ranger une flotte de projets (personnels, clients, travail) : chaque cible peut aller dans un dossier et porter des étiquettes libres. Sans règle, rien ne change à l'écran.

## Règles

Dans **Réglages › Dossiers**, ou `ARGONIS_FOLDERS` / `ARGONIS_LABELS` : une règle par ligne, `nom=motif,motif`.

```
client-a=project:shop*,node:db1*
perso=project:blog,name:vaultwarden
k3s=cluster:k3s-*
```

Un motif est `project:`, `node:`, `namespace:`, `cluster:`, `image:` ou `name:` suivi d'un nom (`*` pour n'importe quoi, casse ignorée), ou un nom seul, comparé à l'identifiant de la cible, à son nom, à l'application Coolify et à la machine.

- La **première** règle de dossier qui désigne une cible la range ; une cible porte **toutes** les étiquettes qui la désignent.
- Un motif `cluster:` vise le cluster Kubernetes d'un pod (sinon la machine qui le porte), et les machines qui sont des nœuds de ce cluster (Argonis installé sur le nœud, ou instance Incus qui porte un k3s).
- Sous chaque règle, l'onglet dit les cibles qu'elle range à sa place dans la liste, nommées comme sur Projets, et celles qu'une règle plus haute ou un choix à la main range déjà ailleurs. Il dit aussi sur quel champ porte le motif.
- Un motif qui ne désigne aucune cible présente est relevé sous sa règle, et dès la saisie, avec le motif voisin qui en désignerait : « `facturation` : ne désigne rien. Vouliez-vous `project:facturation` (3 cibles) ? ». Le voisin est le même nom sur un autre champ (un nom seul qui est en fait un projet compose), sans champ, ou suivi de `*`.
- Sous les règles de dossier, l'onglet liste les cibles restées sans dossier (« 11 cibles sans dossier : … »), avec un lien vers Projets filtré sur elles.
- Une faute de frappe est refusée à l'enregistrement, avec la valeur sans doute voulue : un préfixe proche d'un champ (« `projet:` n'est pas un champ, vouliez-vous `project:` ? »), et une étiquette mal écrite d'une famille qu'Argonis interprète (« `exposition:privé` inconnue, vouliez-vous `exposition:interne` ? »), dans une règle comme à la main. La famille `exposition:` n'accepte que `interne` et `internet` ; `env:` refuse un mot courant pour `prod` ou `test` (`env:production`) et une lettre manquante ou changée (`env:pro`), et laisse passer toute autre valeur (`env:staging`, `env:prod-eu`, `env:prod2`), qui range sans rien changer.

Les étiquettes s'écrivent de la même façon : `env:prod=namespace:prod*`.

## Rangements proposés et choix à la main

- **Proposés** : la page Projets propose des rangements tirés de la flotte (un dossier par projet Coolify, par cluster, par espace de noms ou par machine ; `env:prod` et `env:test` d'après les noms qui le disent : espace de noms, cluster, projet, machine), acceptés d'un clic : leurs règles s'ajoutent à celles des réglages.
- **Un dossier par équipe** : quand des espaces de noms partagent leur préfixe (`paiement-api`, `paiement-jobs`), Argonis propose un dossier par préfixe, `paiement=namespace:paiement-*` : cinq équipes de deux espaces font cinq dossiers, pas dix, et l'espace qu'une équipe crée demain (`paiement-batch`) y entre sans nouvelle règle. Le préfixe est le nom sans son dernier segment, après les segments d'environnement de la fin (`paiement-api-prod` donne aussi `paiement`) ; un nom équipe-environnement donne l'équipe (`paiement-prod`, `paiement-staging` : `paiement`) ; un espace d'un seul segment garde son nom.
- **À la main** : sur la page Projets, « Ranger dans un dossier » sous chaque groupe. Le dossier choisi l'emporte sur les règles, les étiquettes s'ajoutent. Un dossier vide rend la main aux règles. Ces choix ne sont pas des réglages : ils ne sont pas dans la [sauvegarde des réglages](reglages.md#sauvegarder-les-réglages).
- **Exposition** : l'étiquette `exposition:interne` (ou `exposition:internet`) déclare l'exposition d'une cible ou d'une machine, par exemple `exposition:interne=node:db1` ([Exposition](failles.md#criticité-et-exposition)).
- **Environnement** : l'étiquette `env:prod` relève la criticité d'une cible (+10 de priorité), `env:test` l'abaisse (−15) ; une criticité choisie à la main (critique ou faible) l'emporte.

## Où ça se voit

- **Page Projets** : une ligne par dossier, repliable, qui dit combien de gestes il porte et combien sont urgents ; les dossiers qui portent un geste urgent viennent d'abord, ouverts. « filtrer » restreint tout le dashboard à ce dossier. Au-delà de 200 cibles, les groupes se chargent à l'ouverture, et au-delà de huit machines, les autres se replient dans la vue de flotte.
- **Filtre** : `?dossier=nom` (ou `?dossier=-`, les cibles sans dossier) restreint l'Aperçu (sa courbe des 30 jours comprise), À faire, Failles (« Suivies et disparues » comprises), Projets et l'export ; il suit la navigation jusqu'à « × ». `?etiquette=env:prod` fait de même par étiquette (un clic sur une étiquette de Projets), et se combine avec le dossier. L'API et le MCP acceptent `folder` et `label` (voir [api.md](api.md)).
- **Alertes par dossier** : dans **Réglages › Alertes**, le menu « Pour » à côté de l'adresse d'une destination (« tout le parc », un dossier, ou les cibles sans dossier) la réserve aux failles de ce dossier. Écrire `dossier=client-a` après l'adresse (dans `ARGONIS_WEBHOOKS`, par exemple) fait de même ; un nom de dossier qui contient une espace, une virgule ou `=` ne peut pas recevoir de destination. Les événements de la flotte (machine silencieuse, veille, intrusion) ne vont qu'aux destinations sans dossier. Son rapport de la semaine ne parle que du dossier : ses gestes, ses failles corrigées et apparues.
- **Accès limité** : une passkey de lecture, ou un appareil de l'application desktop, peut ne voir qu'un dossier : `argonis passkey add --lecture --dossier client-a`, ou le menu « Voit » de Réglages › Accès ([Sécurité de l'accès](acces.md#passkeys)).
- **Export** : `argonis export --dossier client-a` en sort la liste des failles (`--etiquette env:prod` par étiquette), et `argonis export --format md --dossier client-a` l'état du dossier en Markdown, à coller dans un ticket ([CI et export](ci.md)).
