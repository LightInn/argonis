package store

import (
	"context"
	"encoding/json"
	"strings"
)

// metaSettings : clé de la table meta où les réglages sont enregistrés (JSON). Le paquet
// settings importe store, pas l'inverse : la clé est répétée ici.
const metaSettings = "settings"

// ParseHostCommands lit le réglage host.update_commands : une ligne « cible=commande »,
// « * » pour toutes les cibles. On coupe au premier « = » (la commande peut en contenir) ;
// les lignes vides, les commentaires « # » et les lignes sans cible ou sans commande sont ignorés.
func ParseHostCommands(raw string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		target, cmd, ok := strings.Cut(line, "=")
		target, cmd = strings.TrimSpace(target), strings.TrimSpace(cmd)
		if !ok || target == "" || cmd == "" {
			continue
		}
		out[target] = cmd
	}
	return out
}

// HostCommands renvoie les commandes de mise à jour enregistrées dans les réglages. Une
// lecture impossible donne une table vide : le plan d'action ne doit jamais en dépendre.
func (s *Store) HostCommands(ctx context.Context) map[string]string {
	raw, err := s.Meta(ctx, metaSettings)
	if err != nil || raw == "" {
		return map[string]string{}
	}
	var v map[string]string
	if json.Unmarshal([]byte(raw), &v) != nil {
		return map[string]string{}
	}
	return ParseHostCommands(v["host.update_commands"])
}

// hostCommandFor choisit la commande d'une machine : par son nom, son nom de nœud
// (« infra.dev.vm1 », celui que montrent le dashboard et le MCP) ou l'identifiant de sa
// cible ; sinon celle de « * » ; sinon « ».
func hostCommandFor(cmds map[string]string, keys ...string) string {
	for _, k := range keys {
		if c, ok := cmds[k]; ok && k != "" {
			return c
		}
	}
	return cmds["*"]
}

// TouchData signale que les données dont dépend le plan d'action ont changé sans passer par
// une table des constats (un réglage, par exemple) : le compteur data_gen avance et le cache
// de lecture est invalidé. Sans compteur (base pas encore migrée), il n'y a pas de cache à vider.
func (s *Store) TouchData(ctx context.Context) {
	_, _ = s.db.ExecContext(ctx, `UPDATE data_gen SET n = n + 1 WHERE id = 1`)
	s.InvalidateReadCache()
}
