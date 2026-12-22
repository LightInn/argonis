package store

import (
	"cmp"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/relevance"
)

// Le noyau d'une machine (ActKernel).
//
// Sur une distribution stable, le noyau qui tourne porte des centaines de failles, dont la
// plupart restent ouvertes sans décision de la distribution : elles noyaient tout le reste. Elles
// ne sont ni masquées ni comptées autrement ; elles sont regroupées en un seul geste par machine :
//
//   - un noyau plus récent de la distribution corrige des failles : le mettre à jour, puis
//     redémarrer ;
//   - un noyau plus récent est déjà installé (redémarrage en attente) : redémarrer ;
//   - aucun noyau publié ne corrige ses failles : rien à faire avant le prochain noyau de la
//     distribution. Ce n'est pas un geste : la machine est décrite dans ActionPlan.Kernels et
//     ses failles sont comptées en attente.
//
// Une faille du noyau exploitée en vrai (KEV) reste urgente, et nommée.

// États du noyau d'une machine (KernelState.State).
const (
	KernelUpdate  = "update"  // un noyau publié corrige des failles : mettre à jour puis redémarrer
	KernelReboot  = "reboot"  // le noyau corrigé est installé : redémarrer
	KernelWaiting = "waiting" // rien à faire avant le prochain noyau de la distribution
)

// KernelState : le noyau d'une machine, une ligne par machine dont le noyau a des failles.
type KernelState struct {
	TargetID, Name, Node string
	Project              string // projet de la machine (comme Action.Project)
	State                string
	Action               string   // le geste ActKernel ("" quand il n'y a rien à faire)
	Fixes                int      // failles distinctes que le geste corrige
	Waiting              int      // failles distinctes du noyau sans correctif publié
	WaitingRelevant      int      // dont celles qui vous concernent
	Exploited            []string // failles du noyau exploitées en vrai (KEV), corrigeables ou non
	Urgent               bool     // une faille du noyau exploitée en vrai vous concerne
	// OSEnded : le système de la machine n'est plus suivi par la sécurité (« Debian 11 ») : aucun
	// noyau ne viendra, ses failles attendent pour rien (voir os_eol_actions.go) ; "" sinon.
	OSEnded string
	// Livepatch : les correctifs à chaud en place sur la machine ; "" : aucun, ou inconnu.
	Livepatch string
}

// isKernelFinding : une faille du noyau d'une machine (le paquet source « linux » et ses variantes).
//
// Un conteneur LXC (Incus, Proxmox) tourne sur le noyau de son hôte : les paquets du noyau qu'il
// a installés n'y démarrent jamais, ce ne sont que des paquets comme les autres (mis à jour avec
// eux, sans redémarrage) ; le noyau qui tourne est compté sur l'hôte.
func isKernelFinding(f *Finding) bool {
	return f.Kind == KindHost && isOSPackage(f) && isKernelSource(f.Package) && !f.Deploy.OnHostKernel()
}

// IsKernelFinding : une faille du noyau d'une machine (la liste des failles les replie en une ligne).
func IsKernelFinding(f *Finding) bool { return isKernelFinding(f) }

func kernelKey(f *Finding) string { return ActKernel + "|" + f.TargetID }

// kernelAcc compte, par machine, les failles du noyau.
type kernelAcc struct {
	states map[string]*KernelState
	seen   map[[2]string]bool // (cible, faille) déjà comptée
}

func newKernelAcc() *kernelAcc {
	return &kernelAcc{states: map[string]*KernelState{}, seen: map[[2]string]bool{}}
}

func (k *kernelAcc) state(f *Finding) *KernelState {
	s := k.states[f.TargetID]
	if s == nil {
		s = &KernelState{TargetID: f.TargetID, Name: displayTarget(f), Node: f.Node, Project: projectOf(f), State: KernelWaiting}
		if f.OSEnd.Never() {
			s.OSEnded = f.OSEnd.Name()
		}
		k.states[f.TargetID] = s
	}
	return s
}

// add compte une faille du noyau : sans correctif, elle attend ; avec, le geste du noyau la corrige.
func (k *kernelAcc) add(f *Finding) {
	key := [2]string{f.TargetID, f.VulnID}
	if k.seen[key] {
		return
	}
	k.seen[key] = true
	s := k.state(f)
	if f.KEV {
		s.Exploited = append(s.Exploited, f.VulnID)
		s.Urgent = s.Urgent || f.Relevance == relevance.Relevant
	}
	if f.Fixed != "" {
		s.Action = kernelKey(f)
		return
	}
	s.Waiting++
	if f.Relevance == relevance.Relevant {
		s.WaitingRelevant++
	}
}

// list : les machines, celles qui ont un geste d'abord, puis par nom. fixes et reboot viennent
// des gestes du noyau construits.
func (k *kernelAcc) list(acc map[string]*actAcc) []KernelState {
	out := make([]KernelState, 0, len(k.states))
	for _, s := range k.states {
		if x := acc[s.Action]; x != nil {
			s.Fixes = len(x.vulns)
			s.State = KernelUpdate
			if x.reboot {
				s.State = KernelReboot
			}
		} else {
			s.Action = ""
		}
		slices.Sort(s.Exploited)
		out = append(out, *s)
	}
	slices.SortFunc(out, func(p, q KernelState) int {
		return cmp.Or(boolCmp(q.Action != "", p.Action != ""), boolCmp(q.Urgent, p.Urgent), cmp.Compare(p.Name, q.Name))
	})
	return out
}

// withLivepatch ajoute les correctifs à chaud actifs de chaque machine.
func withLivepatch(ks []KernelState, targets []TargetSummary) []KernelState {
	live := map[string]string{}
	for i := range targets {
		if t := &targets[i]; t.Livepatch != "" {
			live[t.ID] = t.Livepatch
		}
	}
	for i := range ks {
		ks[i].Livepatch = live[ks[i].TargetID]
	}
	return ks
}

// kernelSteps : mettre à jour le noyau puis redémarrer, ou seulement redémarrer quand le noyau
// corrigé est déjà installé. Les failles exploitées en vrai sont nommées.
func kernelSteps(a *Action, x *actAcc, target, override string) ([]string, string) {
	var steps []string
	var cmd string
	if x.reboot {
		a.Title = "Redémarrer " + target + " sur son noyau à jour"
		var step string
		step, cmd = rebootOn(a.Deploy, target)
		steps = append(steps,
			"Un noyau plus récent est déjà installé, mais "+target+" n'a pas redémarré dessus : ses correctifs ne sont pas actifs.",
			step)
	} else {
		steps, cmd = kernelUpdateSteps(a, x, target, override)
	}
	steps = append(steps, restartAlso(x.restart)...)
	a.Restart = x.restart
	if len(x.kev) > 0 {
		steps = append(steps, "Corrige des failles du noyau exploitées en vrai : "+strings.Join(x.kev, ", ")+".")
	}
	return steps, cmd
}

// kernelUpdateSteps : mettre à jour le noyau (depuis l'hôte pour une VM Incus), puis redémarrer.
func kernelUpdateSteps(a *Action, x *actAcc, target, override string) ([]string, string) {
	a.Title = "Mettre à jour le noyau " + de(target) + " puis redémarrer"
	step, cmd := "Lancer la procédure de mise à jour de "+target+" avec votre outil de déploiement (voir la commande).", override
	if override == "" {
		step, cmd = upgradeOn(a.Deploy, target, upgradeCmd(x.ecos))
	}
	then := "Redémarrer ensuite " + target
	if guestOf(a.Deploy) {
		_, reboot := rebootOn(a.Deploy, target)
		then += " depuis l'hôte (" + reboot + ")"
	}
	return []string{step, then + " : le nouveau noyau ne protège qu'une fois démarré (hors heures d'usage, ses services s'interrompent le temps du redémarrage)."}, cmd
}
