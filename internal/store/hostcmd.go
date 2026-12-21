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
// commence par un instantané (« avant-argonis-<jour> ») et finit par la façon d'y revenir, à ne
// suivre que si le geste a mal tourné. La commande à copier le prend d'abord : la suite ne part
// que s'il existe. La prise garde le premier instantané du jour (le bon point de retour) : un
// second geste sur la même instance, ou une nouvelle tentative, ne bute pas sur un nom déjà pris.
// Rien pour un hôte physique, un conteneur Docker ou un geste sans commande.
func guestSnapshot(a *Action, steps []string, cmd string, now time.Time) ([]string, string) {
	if cmd == "" || !snapshotKinds[a.Kind] || !guestOf(a.Deploy) {
		return steps, cmd
	}
	s := snapshotCommands(a.Deploy, "avant-argonis-"+now.Format(time.DateOnly))
	first := "Instantané avant le geste, en tête de la commande : " + s.take
	if s.noSnap != "" {
		first += " (stockage sans instantané, répertoire ou LVM non fin : sauvegarder plutôt avec " + s.noSnap + ")"
	}
	out := make([]string, 0, len(steps)+2)
	out = append(out, first)
	out = append(out, steps...)
	out = append(out, "Seulement si le geste a mal tourné, y revenir (ce qui a été écrit depuis est perdu) : "+s.back+
		". Sinon, une fois le geste validé, le supprimer : "+s.drop+".")
	return out, s.take + " && " + cmd
}

// guestSnap : les commandes d'un instantané d'instance.
type guestSnap struct {
	take, back, drop string // prendre (s'il n'existe pas déjà), y revenir, le supprimer
	noSnap           string // Proxmox : la sauvegarde quand le stockage n'a pas d'instantané
}

// snapshotCommands : l'instantané name d'une instance. La prise s'écrit sans groupement
// (« { …; } » : fish 4.0 le refuse, rien ne s'exécute) : « a || b && geste » se lit
// « (a || b) && geste » dans sh, bash, zsh et fish, && et || étant de même priorité, de gauche
// à droite. Incus : « incus snapshot » (Incus 0.1 et
// plus) ; Proxmox : pct pour un conteneur LXC, redémarré après un retour (--start, PVE 7.3).
func snapshotCommands(d *report.Deploy, name string) guestSnap {
	if d.Runtime == report.RuntimeIncusHost {
		on := incusProjectFlag(d) + " " + shellWord(d.Instance) + " " + name
		return guestSnap{
			take: "incus snapshot show" + on + " >/dev/null 2>&1 || incus snapshot create" + on,
			back: "incus snapshot restore" + on,
			drop: "incus snapshot delete" + on,
		}
	}
	id := shellWord(d.Instance)
	return guestSnap{
		take:   "pct listsnapshot " + id + " | grep -qw " + name + " || pct snapshot " + id + " " + name,
		back:   "pct rollback " + id + " " + name + " --start 1",
		drop:   "pct delsnapshot " + id + " " + name,
		noSnap: "vzdump " + id,
	}
}
