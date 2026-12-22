package store

import (
	"fmt"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Objets Kubernetes d'un geste. La même image (ou le même chart) peut tourner dans plusieurs
// charges de travail, chacune déployée par son outil : release Helm, HelmRelease de Flux,
// application Argo CD, Kustomization de Flux ou manifeste appliqué à la main. Le geste dit quel
// objet changer, et où (cluster, espace de noms), plutôt que l'image seule ; avec plusieurs
// objets, chacun a son « Où » et sa commande.

// ActionPlace : un objet Kubernetes à changer pour ce geste.
type ActionPlace struct {
	Cluster, Namespace string
	Manager            string   // report.Manager* (kubectl : manifeste appliqué à la main)
	Name               string   // release, application ou Kustomization ; charge de travail pour un manifeste
	Label              string   // « la HelmRelease boutique/web », « le manifeste de Deployment/web (boutique) »
	Workloads          []string // charges de travail touchées (« Deployment/web »)
	Nodes              []string // nœuds qui en rapportent les cibles, triés
	deploy             *report.Deploy
}

// placeOf : l'objet à changer pour une cible Kubernetes, et sa clé (ok faux hors Kubernetes).
func placeOf(d *report.Deploy) (key string, p ActionPlace, ok bool) {
	if d == nil || d.Runtime != report.RuntimeKube || d.Workload == "" {
		return "", ActionPlace{}, false
	}
	p = ActionPlace{Cluster: d.Cluster, Namespace: d.Namespace, Manager: d.Manager, Name: d.Release, deploy: d}
	switch d.Manager {
	case report.ManagerHelm, report.ManagerFluxHelm, report.ManagerArgoCD, report.ManagerFluxKust:
	default:
		p.Manager = report.ManagerKubectl
	}
	if p.Manager == report.ManagerKubectl || p.Name == "" {
		p.Manager, p.Name = report.ManagerKubectl, d.Workload
	}
	if p.Manager == report.ManagerKubectl && d.Owner != "" {
		p.Manager, p.Name = report.ManagerOperator, d.Owner
	}
	p.Label = placeLabel(p)
	return strings.Join([]string{p.Cluster, p.Namespace, p.Manager, p.Name}, "\x00"), p, true
}

// placeLabel : l'objet tel qu'il se nomme dans son outil.
func placeLabel(p ActionPlace) string {
	nsName := p.Name
	if p.Namespace != "" {
		nsName = p.Namespace + "/" + p.Name
	}
	switch p.Manager {
	case report.ManagerFluxHelm:
		return "la HelmRelease " + nsName
	case report.ManagerHelm:
		return "la release Helm " + nsName
	case report.ManagerArgoCD:
		return "l'application Argo CD " + p.Name
	case report.ManagerFluxKust:
		return "la Kustomization Flux " + p.Name
	case report.ManagerOperator:
		kind, name := ownerNames(p.Name)
		if p.Namespace != "" {
			name = p.Namespace + "/" + name
		}
		return "la ressource " + kind + " " + name
	}
	if p.Namespace != "" {
		return "le manifeste de " + p.Name + " (" + p.Namespace + ")"
	}
	return "le manifeste de " + p.Name
}

// addPlace range la cible d'un constat sous son objet Kubernetes.
func (x *actAcc) addPlace(f *Finding) {
	if x.a.Kind == ActService {
		return // composant de k3s ou RKE2 (bundledKey) : rien à changer dans le cluster, la distribution le redéploie
	}
	key, p, ok := placeOf(f.Deploy)
	if !ok {
		x.elsewhere = true
		return
	}
	i := slices.IndexFunc(x.placeKeys, func(k string) bool { return k == key })
	if i < 0 {
		x.placeKeys = append(x.placeKeys, key)
		x.a.Places = append(x.a.Places, p)
		i = len(x.a.Places) - 1
	}
	pl := &x.a.Places[i]
	if w := f.Deploy.Workload; !slices.Contains(pl.Workloads, w) {
		pl.Workloads = append(pl.Workloads, w)
	}
	if !slices.Contains(pl.Nodes, f.Node) {
		pl.Nodes = append(pl.Nodes, f.Node)
		slices.Sort(pl.Nodes)
	}
}

// onlyPlaces : toutes les cibles du geste sont dans Kubernetes, rangées sous leurs objets.
func (x *actAcc) onlyPlaces() bool { return len(x.a.Places) > 0 && !x.elsewhere }

// placeTitle nomme dans le titre d'un geste d'image ou de chart l'objet Kubernetes à changer :
// « Mettre à jour l'image nginx dans la HelmRelease boutique/web », « Mettre à jour le chart
// Helm postgresql (release db/pg) », ou leur nombre.
func placeTitle(a *Action, x *actAcc) {
	if !x.onlyPlaces() || a.LocalBuild {
		return
	}
	chart := strings.HasPrefix(a.Title, "Mettre à jour le chart")
	switch {
	case len(a.Places) > 1 && chart:
		a.Title += fmt.Sprintf(" (%d objets Kubernetes)", len(a.Places))
	case len(a.Places) > 1:
		a.Title += fmt.Sprintf(" dans %d objets Kubernetes", len(a.Places))
	case chart:
		a.Title += " (" + bareLabel(a.Places[0]) + ")"
	default:
		a.Title += " dans " + a.Places[0].Label
	}
}

// bareLabel : l'objet sans article, et « release » seul après « chart Helm ».
func bareLabel(p ActionPlace) string {
	if p.Manager == report.ManagerHelm {
		return strings.Replace(p.Label, "la release Helm ", "release ", 1)
	}
	for _, art := range []string{"la ", "le ", "l'"} {
		if l, ok := strings.CutPrefix(p.Label, art); ok {
			return l
		}
	}
	return p.Label
}

// placesSteps : pour plusieurs objets, les étapes de chacun (son « Où », sa façon de changer
// la version) et sa commande dans l'étape : chacun peut viser un autre cluster, une commande
// unique à copier serait trompeuse. ok faux : un seul objet, les étapes habituelles suffisent.
func placesSteps(a *Action, x *actAcc, steps func(*report.Deploy, []string) ([]string, string)) (out []string, ok bool) {
	if !x.onlyPlaces() || len(a.Places) < 2 {
		return nil, false
	}
	out = append(out, fmt.Sprintf("Cette image tourne dans %d objets Kubernetes : changer chacun.", len(a.Places)))
	for _, p := range a.Places {
		more, cmd := steps(p.deploy, p.Nodes)
		out = append(out, more...)
		if cmd != "" {
			out = append(out, "Commande pour "+p.Label+" : "+cmd)
		}
	}
	return out, true
}

// placeNodes : les nœuds de l'objet du geste quand il n'y en a qu'un, sinon ceux des cibles.
func placeNodes(a *Action) []string {
	if len(a.Places) == 1 {
		return a.Places[0].Nodes
	}
	var nodes []string
	for _, t := range a.Targets {
		nodes = append(nodes, cmpSlice(t.Nodes, []string{t.Node})...)
	}
	slices.Sort(nodes)
	return slices.Compact(nodes)
}

// sortPlaces range les objets par cluster, espace de noms puis nom, pour un ordre stable.
func sortPlaces(a *Action) {
	slices.SortStableFunc(a.Places, func(p, q ActionPlace) int {
		return strings.Compare(p.Cluster+"\x00"+p.Namespace+"\x00"+p.Label, q.Cluster+"\x00"+q.Namespace+"\x00"+q.Label)
	})
}
