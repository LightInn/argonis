package notify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// patchQualifies : la faille mérite qu'on la surveille jusqu'au correctif. Priorité au
// moins haute, ou exploitée (KEV), ou sur une cible exposée.
func patchQualifies(f store.Finding) bool {
	return f.KEV || f.Exposed || f.Priority >= store.MinPriority(store.PriorityHigh)
}

func patchKey(f store.Finding) string {
	return f.TargetID + "|" + f.VulnID + "|" + f.Ecosystem + "/" + f.Package + "@" + f.Version
}

// WatchPatches repère, à chaque tour du collecteur, ce qui est devenu corrigeable :
//
//   - une faille pertinente (priorité au moins haute, exploitée ou exposée) qui passe de
//     « sans correctif » à une version corrigée publiée ;
//   - une nouvelle version publiée d'une image ou d'un chart (mises à jour de la base).
//
// L'état précédent est gardé dans meta : au premier passage, on mémorise sans rien dire
// (pas de déluge au démarrage ni après une mise à jour d'Argonis). Les correctifs vont au
// journal que le dashboard affiche et à la page des mises à jour, JAMAIS en message : une
// version publiée n'est pas une urgence. Ce qu'on peut faire maintenant (exploitée ou exposée,
// avec un correctif) est signalé par Run, dans la limite d'un message par jour.
func WatchPatches(ctx context.Context, st *store.Store, n *Notifier, alert bool, now time.Time) error {
	vulnEvents, waiting, err := watchVulns(ctx, st, n, alert)
	if err != nil {
		return err
	}
	verEvents, seen, err := watchVersions(ctx, st, n, alert)
	if err != nil {
		return err
	}
	var log []store.PatchEvent
	for _, e := range append(vulnEvents, verEvents...) {
		log = append(log, e.log)
	}
	if len(log) > 0 {
		if err := st.AppendPatchLog(ctx, now, log); err != nil {
			return err
		}
	}
	if err := st.SetPatchSet(ctx, store.MetaPatchWaiting, waiting); err != nil {
		return err
	}
	return st.SetPatchSet(ctx, store.MetaPatchBumps, seen)
}

type patchEvent struct {
	Event
	send bool
	log  store.PatchEvent
}

func watchVulns(ctx context.Context, st *store.Store, n *Notifier, alert bool) (events []patchEvent, waiting map[string]bool, err error) {
	prev, known, err := st.PatchSet(ctx, store.MetaPatchWaiting)
	if err != nil {
		return nil, nil, err
	}
	fs, err := st.Findings(ctx, store.FindingFilter{Relevance: relevance.Relevant, Limit: 5000})
	if err != nil {
		return nil, nil, err
	}
	waiting = map[string]bool{}
	type group struct {
		name   string
		fs     []store.Finding
		urgent bool
	}
	var groups []*group
	byTarget := map[string]*group{}
	for _, f := range fs {
		if !patchQualifies(f) {
			continue
		}
		k := patchKey(f)
		if f.Fixed == "" {
			waiting[k] = true
			continue
		}
		if !known || !prev[k] {
			continue
		}
		g := byTarget[f.TargetID]
		if g == nil {
			g = &group{name: DisplayName(f)}
			byTarget[f.TargetID] = g
			groups = append(groups, g)
		}
		g.fs = append(g.fs, f)
		g.urgent = g.urgent || f.KEV || f.Priority >= store.MinPriority(store.PriorityUrgent)
	}
	link := ""
	if n != nil && n.Link != "" {
		link = strings.TrimRight(n.Link, "/") + "/"
	}
	for _, g := range groups {
		sum, ids, kev := summarizeFixes(g.fs)
		events = append(events, patchEvent{
			Event: Event{Tag: "PATCH", Subject: g.name, Summary: sum, Link: link, Status: "corrigeable", Urgent: g.urgent},
			send:  false, // journal seulement : Run alerte quand c'est à faire maintenant (Actionable)
			log:   store.PatchEvent{At: time.Now().UTC(), Kind: "vuln", Subject: g.name, Summary: sum, IDs: ids, Urgent: g.urgent || kev > 0},
		})
	}
	return events, waiting, nil
}

// summarizeFixes : « 3 failles corrigeables (dont 1 exploitée) : axios → 1.0.1, vite → 5.1 ».
func summarizeFixes(fs []store.Finding) (summary string, ids []string, kev int) {
	var pkgs []string
	for _, f := range fs {
		if !slices.Contains(ids, f.VulnID) {
			ids = append(ids, f.VulnID)
			if f.KEV {
				kev++
			}
		}
		p := f.Package + " → " + f.Fixed
		if !slices.Contains(pkgs, p) {
			pkgs = append(pkgs, p)
		}
	}
	noun := "faille devient corrigeable"
	if len(ids) > 1 {
		noun = "failles deviennent corrigeables"
	}
	summary = fmt.Sprintf("%d %s", len(ids), noun)
	if kev > 0 {
		summary += fmt.Sprintf(" (dont %d exploitée", kev)
		if kev > 1 {
			summary += "s"
		}
		summary += ")"
	}
	shown := pkgs
	if len(shown) > 3 {
		shown = shown[:3]
	}
	summary += " : " + strings.Join(shown, ", ")
	if len(pkgs) > 3 {
		summary += fmt.Sprintf(" +%d", len(pkgs)-3)
	}
	return summary, ids, kev
}

func watchVersions(ctx context.Context, st *store.Store, n *Notifier, alert bool) (events []patchEvent, seen map[string]bool, err error) {
	prev, known, err := st.PatchSet(ctx, store.MetaPatchBumps)
	if err != nil {
		return nil, nil, err
	}
	bumps, err := st.Bumps(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	seen = map[string]bool{}
	link := ""
	if n != nil && n.Link != "" {
		link = strings.TrimRight(n.Link, "/") + "/bumps"
	}
	done := map[string]bool{}
	for _, b := range bumps {
		// Seuls comptent les composants qui tournent : images et charts, versions épinglées.
		if (b.Kind != "image" && b.Kind != kindHelm) || b.Floating || b.Latest == "" {
			continue
		}
		k := b.ID + "→" + b.Latest
		seen[k] = true
		if !known || prev[k] {
			continue
		}
		g := b.Name + "→" + b.Latest // une alerte par composant, pas par déploiement
		if done[g] {
			continue
		}
		done[g] = true
		what := "image"
		if b.Kind == kindHelm {
			what = "chart"
		}
		sum := fmt.Sprintf("Nouvelle version de l'%s %s : %s → %s", what, b.Name, b.Current, b.Latest)
		if b.Kind == kindHelm {
			sum = fmt.Sprintf("Nouvelle version du chart %s : %s → %s", b.Name, b.Current, b.Latest)
		}
		if b.Owner != "" {
			sum += " (" + b.Owner
			if b.Namespace != "" {
				sum += ", " + b.Namespace
			}
			sum += ")"
		}
		l := link
		if b.URL != "" {
			l = b.URL
		}
		events = append(events, patchEvent{
			Event: Event{Tag: "PATCH", Subject: b.Name, Summary: sum, Link: l, Status: "version publiée"},
			send:  false, // jamais poussée : une version publiée n'est pas une urgence (page des mises à jour)
			log:   store.PatchEvent{At: time.Now().UTC(), Kind: "version", Subject: b.Name, Summary: sum},
		})
	}
	return events, seen, nil
}

// kindHelm : mise à jour d'un chart Helm (store.Bump.Kind)
const kindHelm = "helm"
