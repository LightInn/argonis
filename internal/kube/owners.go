package kube

import (
	"context"
	"net/url"
	"strings"
)

// Objets posés par un opérateur (issue 54). Un StatefulSet créé par ECK, un pod créé par
// CloudNativePG appartiennent à une ressource personnalisée (ownerReferences) : l'opérateur remet
// l'image que dit cette ressource. C'est donc elle qui se change, et c'est elle, pas l'objet qui
// porte les pods, que Flux, Argo CD ou Helm étiquettent.

// OwnerLabel : la ressource personnalisée qui possède la charge de travail, « Genre.groupe/nom »
// (Elasticsearch.elasticsearch.k8s.elastic.co/logs), dans le même espace de noms.
const OwnerLabel = "argonis.io/owner"

// maxOwnerDepth : une ressource peut en posséder une autre (Kafka, puis StrimziPodSet).
const maxOwnerDepth = 4

// customOwner : le propriétaire qui pose l'objet, si c'est une ressource personnalisée. Les genres
// de Kubernetes (ReplicaSet, Job, Node) n'ont pas de point dans leur groupe.
func customOwner(m meta) (owner, bool) {
	for _, o := range m.Owners {
		group, _, ok := strings.Cut(o.APIVersion, "/")
		if ok && strings.Contains(group, ".") && !strings.HasSuffix(group, ".cattle.io") && o.Kind != "" && o.Name != "" && (o.Controller || len(m.Owners) == 1) {
			return o, true
		}
	}
	return owner{}, false
}

// label : « Genre.groupe/nom ».
func (o owner) label() string {
	group, _, _ := strings.Cut(o.APIVersion, "/")
	return o.Kind + "." + group + "/" + o.Name
}

// ownerReader lit les ressources personnalisées qui possèdent des charges de travail, un genre à
// la fois et une seule fois par tour ; leurs métadonnées seulement.
type ownerReader struct {
	c     *Client
	kinds map[string]map[string]meta // apiVersion|Genre → « espace/nom » → métadonnées
}

// kind lit toutes les ressources d'un genre. Sans droit, ou genre inconnu : vide.
func (r *ownerReader) kind(ctx context.Context, o owner) map[string]meta {
	key := o.APIVersion + "|" + o.Kind
	if ms, ok := r.kinds[key]; ok {
		return ms
	}
	ms := map[string]meta{}
	r.kinds[key] = ms
	group, version, _ := strings.Cut(o.APIVersion, "/")
	base := "/apis/" + url.PathEscape(group) + "/" + url.PathEscape(version)
	var l struct {
		Resources []struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
		} `json:"resources"`
	}
	if r.c.getJSON(ctx, base, nil, &l) != nil {
		return ms
	}
	for _, res := range l.Resources {
		if res.Kind != o.Kind || strings.Contains(res.Name, "/") { // « elasticsearches/status » : une sous-ressource
			continue
		}
		for _, m := range r.c.workloads(ctx, base+"/"+url.PathEscape(res.Name)) {
			ms[m.Namespace+"/"+m.Name] = m
		}
		break
	}
	return ms
}

// labels : la ressource qui possède m, en remontant jusqu'à celle que vous avez écrite, et les
// labels qui disent qui la déploie. nil : m n'appartient à aucune ressource personnalisée.
func (r *ownerReader) labels(ctx context.Context, m meta) map[string]string {
	ns := m.Namespace
	o, ok := customOwner(m)
	if !ok {
		return nil
	}
	parent, found := r.kind(ctx, o)[ns+"/"+o.Name]
	for range maxOwnerDepth {
		up, more := customOwner(parent)
		if !found || !more {
			break
		}
		o = up
		parent, found = r.kind(ctx, o)[ns+"/"+o.Name]
	}
	out := map[string]string{}
	if found {
		out = deployLabels(parent)
		delete(out, "helm.sh/chart") // la version du chart n'est pas celle de l'image que pose l'opérateur
	}
	out[OwnerLabel] = o.label()
	return out
}

// inherit complète les labels d'une charge de travail par ceux de la ressource qui la possède : les
// siens prévalent.
func inherit(ls, parent map[string]string) {
	for k, v := range parent {
		if _, ok := ls[k]; !ok {
			ls[k] = v
		}
	}
}
