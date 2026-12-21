package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/report"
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
	_, _ = s.exec(ctx, `UPDATE data_gen SET n = n + 1 WHERE id = 1`)
	s.InvalidateReadCache()
}

// snapshotKinds : les gestes qui changent le système d'une instance (paquets, noyau, services,
// redémarrage), à rendre réversibles par un instantané.
var snapshotKinds = map[string]bool{ActHost: true, ActKernel: true, ActService: true, ActRestart: true}

// guestSnapshot : le geste d'une instance Incus ou d'un conteneur Proxmox, lancé depuis l'hôte,
// commence par un instantané (« avant-argonis-<jour> ») et finit par la commande qui y revient.
// La commande à copier le prend d'abord : la suite ne part que s'il a réussi. Rien pour un hôte
// physique, un conteneur Docker ou un geste sans commande.
func guestSnapshot(a *Action, steps []string, cmd string, now time.Time) ([]string, string) {
	if cmd == "" || !snapshotKinds[a.Kind] || !guestOf(a.Deploy) {
		return steps, cmd
	}
	take, back := snapshotCommands(a.Deploy, "avant-argonis-"+now.Format(time.DateOnly))
	out := make([]string, 0, len(steps)+2)
	out = append(out, take)
	out = append(out, steps...)
	return append(out, back), take + " && " + cmd
}

// snapshotCommands : prendre l'instantané name d'une instance, et y revenir. Incus : la forme
// « incus snapshot create|restore » (Incus 0.1 et plus) ; Proxmox : pct pour un conteneur LXC.
func snapshotCommands(d *report.Deploy, name string) (take, back string) {
	if d.Runtime == report.RuntimeIncusHost {
		on := incusProjectFlag(d) + " " + shellWord(d.Instance) + " " + name
		return "incus snapshot create" + on, "incus snapshot restore" + on
	}
	on := " " + shellWord(d.Instance) + " " + name
	return "pct snapshot" + on, "pct rollback" + on
}
