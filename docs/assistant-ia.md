# Assistant IA (MCP)

Deux serveurs MCP ([Model Context Protocol](https://modelcontextprotocol.io)) donnent Argonis à un assistant (Claude Desktop, Claude Code…) :

- **sur votre poste**, celui d'Argonis Desktop, qui lit les serveurs appairés et peut aussi régler et suivre (voir [son README](../desktop/README.md#assistant-ia-mcp)) ;
- **sur le principal**, `argonis mcp`, en lecture seule, décrit ici.

## `argonis mcp`

`argonis mcp` parle MCP sur l'entrée et la sortie standard. La base est ouverte **en lecture seule** (`PRAGMA query_only`) : l'assistant lit, il ne peut rien changer. Outils proposés :

| Outil | Rôle |
|---|---|
| `argonis_summary` | compteurs, urgences, failles exploitées, machines, cibles les plus menacées, dernière analyse ; les cibles sont comptées, et listées par pages avec `targets=true` ou un filtre `node`, `project`, `query` (`limit`, `offset`) |
| `argonis_findings` | constats triés par priorité ; filtres `priority`, `severity`, `target`, `project`, `query`, `kev`, `fixable`, `dismissed`, `relevance`, `limit`, `folder`, `label` ; les versions d'un même paquet tiennent sur une ligne (`versions`), les longues listes de CVE sont coupées avec leur total (`cves_total`) |
| `argonis_target` | une cible, son application Coolify et ses failles |
| `argonis_vuln` | fiche d'une faille (OSV, GHSA ou CVE) et cibles touchées |
| `argonis_remediation` | pour un constat (cible + faille) : étape du cycle de vie et options de remédiation, la plus adaptée marquée |
| `argonis_intrusion` | état du contrôle d'intrusion de chaque machine et ses signaux ([Détecter une intrusion](intrusions.md)) |

## Le brancher par SSH

Le plus sûr est une **clé SSH dédiée qui ne peut lancer que cette commande**. Sur le principal, dans `~/.ssh/authorized_keys` de votre utilisateur (qui doit pouvoir faire `sudo -u argonis`) :

```
command="sudo -n -u argonis /usr/local/bin/argonis mcp",restrict ssh-ed25519 AAAA… argonis-mcp
```

avec dans `/etc/sudoers.d/argonis-mcp` : `votre-utilisateur ALL=(argonis) NOPASSWD: /usr/local/bin/argonis mcp`. Puis, sur votre poste, dans la configuration MCP de votre client :

```json
{
  "mcpServers": {
    "argonis": {
      "command": "ssh",
      "args": ["-i", "~/.ssh/argonis-mcp", "-T", "votre-utilisateur@vps1", "argonis-mcp"]
    }
  }
}
```

Le dernier argument est ignoré : la clé impose la commande. Exemples de questions : « Qu'est-ce que je dois corriger en premier cette semaine ? », « Quelles applications Coolify sont touchées par CVE-2026-… ? ».
