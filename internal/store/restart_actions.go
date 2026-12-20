package store

import (
	"strconv"
	"strings"
)

// Le redémarrage nécessaire (ActRestart).
//
// Une mise à jour installée ne protège qu'une fois chargée : un noyau plus récent attend que la
// machine redémarre, une bibliothèque remplacée que les services qui l'ont en mémoire
// redémarrent. Le collecteur le relève sur l'hôte (/var/run/reboot-required et ses paquets, un
// noyau installé plus récent que celui qui tourne, les services dont un processus garde un
// fichier de code supprimé) ; le plan en fait un geste court, qui ne corrige aucune faille
// connue de plus mais rend actifs des correctifs déjà installés. Quand la machine a déjà un
// geste du noyau, qui finit par un redémarrage, celui-ci le dit à sa place.

// ActRestart : redémarrer une machine, ou les services qui tournent sur un code remplacé.
const ActRestart = "restart"

// ActionRestart décrit le geste ActRestart (et ce qu'un geste du noyau redémarre en plus).
type ActionRestart struct {
	Reboot   bool     // la machine attend un redémarrage
	Packages []string // paquets qui ont demandé ce redémarrage, quand la distribution le dit
	Services []string // unités systemd qui tournent encore avec une bibliothèque remplacée
}

// restartActions ajoute le geste de redémarrage des machines qui en attendent un.
func restartActions(acc map[string]*actAcc, sn *snapshot) {
	for i := range sn.targets {
		t := &sn.targets[i]
		if t.Kind != KindHost || !t.RebootRequired && len(t.RestartServices) == 0 {
			continue
		}
		r := &ActionRestart{Reboot: t.RebootRequired, Packages: t.RebootPkgs, Services: t.RestartServices}
		if k := acc[ActKernel+"|"+t.ID]; k != nil {
			k.restart = r
			continue
		}
		key := ActRestart + "|" + t.ID
		acc[key] = &actAcc{
			a: Action{
				ID: key, Kind: ActRestart, Project: t.Node, Deploy: t.Deploy, Restart: r,
				Targets: []ActionTarget{{ID: t.ID, Name: t.Name, Node: t.Node}},
			},
			vulns: map[string]bool{}, targets: map[string]bool{t.ID: true}, via: map[string]int{}, ecos: map[string]bool{},
			pkgs: map[string]bool{}, managers: map[string]bool{}, restart: r,
		}
	}
}

// restartSteps : redémarrer la machine, ou seulement ses services.
func restartSteps(a *Action, r *ActionRestart, target string) ([]string, string) {
	if r.Reboot {
		a.Title = "Redémarrer " + target
		why := "Une mise à jour installée attend un redémarrage de " + target
		if len(r.Packages) > 0 {
			why += " (demandé par " + strings.Join(r.Packages, ", ") + ")"
		}
		steps := make([]string, 0, 3)
		steps = append(steps,
			why+" : d'ici là, ses correctifs ne sont pas tous actifs.",
			"Redémarrer "+target+" (hors heures d'usage : ses services s'interrompent le temps du redémarrage).")
		return append(steps, restartAlso(r)...), "sudo reboot"
	}
	a.Title = "Redémarrer " + unitsLabel(r.Services) + " sur " + target
	words := make([]string, len(r.Services))
	for i, s := range r.Services {
		words[i] = shellWord(s)
	}
	return []string{
		"Ces services tournent encore avec une bibliothèque remplacée par une mise à jour : la correction n'est active qu'après leur redémarrage.",
		"Les redémarrer un à un (une brève coupure chacun) ; redémarrer la machine revient au même.",
	}, "sudo systemctl restart " + strings.Join(words, " ")
}

// restartAlso : ce qu'un redémarrage de la machine relance en plus (geste du noyau compris).
func restartAlso(r *ActionRestart) []string {
	if r == nil || len(r.Services) == 0 {
		return nil
	}
	return []string{"Le redémarrage relance aussi les services qui tournent avec une bibliothèque remplacée : " + strings.Join(r.Services, ", ") + "."}
}

// unitsLabel : « nginx et ssh », « 5 services ».
func unitsLabel(units []string) string {
	names := make([]string, len(units))
	for i, u := range units {
		names[i] = strings.TrimSuffix(u, ".service")
	}
	switch {
	case len(names) == 1:
		return names[0]
	case len(names) <= 3:
		return strings.Join(names[:len(names)-1], ", ") + " et " + names[len(names)-1]
	}
	return strconv.Itoa(len(names)) + " services"
}
