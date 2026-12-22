// Package kube inventorie les charges de travail d'un cluster Kubernetes (k3s, k8s…)
// sans passer par un moteur de conteneurs : la liste des pods vient de l'API du
// cluster, et les images sont téléchargées depuis leur registre pour être analysées.
// Il remplace le client Docker du collecteur (même interface).
package kube

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/LightInn/argonis/internal/bump"
	"github.com/LightInn/argonis/internal/docker"
	"github.com/LightInn/argonis/internal/scanerr"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// OwnAnnotation est l'annotation qui, posée sur un pod ou son gabarit, désigne un logiciel développé par vous.
const OwnAnnotation = "argonis.io/own"

// Client lit l'API Kubernetes (lecture seule).
type Client struct {
	base  string
	token func() string
	http  *http.Client

	// IgnoreNamespaces : espaces de noms laissés de côté.
	IgnoreNamespaces []string
	// Arch : architecture des images téléchargées (défaut : celle de ce processus).
	Arch string
	// RegistriesFiles : registries.yaml de k3s ou RKE2, source d'identifiants de registre
	// (défaut : bump.RegistriesFiles).
	RegistriesFiles []string
	// Registries : identifiants déjà lus sur le nœud (collecteur sur l'hôte Incus : le
	// registries.yaml est dans la VM, pas sur l'hôte). Passent avant les autres sources.
	Registries authn.Keychain
	// NodeName : ne lire que les pods de ce nœud (Argonis installé sur un nœud k3s : chaque
	// nœud rapporte ses propres pods, aucun n'est compté deux fois). Vide : tout le cluster.
	NodeName string
	// Kubeconfig : le fichier d'où viennent les identifiants, chemin de la machine (vide : compte
	// de service du pod, ou identifiants passés directement). Sert à dire quoi vérifier sur un refus.
	Kubeconfig string
	// Local : magasin d'images du nœud (containerd de k3s). Une image y est exportée telle
	// qu'elle tourne, sans registre ; le registre reste le recours.
	Local LocalImages
	// KubeletIdentity : le client lit le cluster avec l'identité du kubelet (nœud agent) :
	// Ingress et labels des charges de travail lui sont refusés.
	KubeletIdentity bool
	// YieldToCluster : sur un nœud, céder la place à un Argonis qui lit déjà tout le cluster
	// depuis un pod (chart Helm) : ses pods ne sont alors pas rapportés ici.
	YieldToCluster bool
	// ClusterNamespace : espace de noms de la release Helm d'Argonis (défaut : argonis). Sur un
	// agent, qui ne lit pas les liaisons RBAC, seul un Argonis de cet espace fait céder le nœud.
	ClusterNamespace string
	// Cluster : nom du cluster porté par ses pods (ARGONIS_CLUSTER_NAME). Vide : l'empreinte
	// de son autorité (voir ClusterName).
	Cluster string
	caID    string // empreinte de l'autorité du cluster

	mu       sync.Mutex
	pulls    map[string]pull // imageID → comment la télécharger
	secret   map[string]authn.Keychain
	warnings []string // ceux du dernier tour (voir Warnings)
	yielded  bool     // au dernier tour, les pods ont été laissés à l'Argonis du cluster
}

type pull struct {
	ref       string
	local     string // nom de l'image dans le containerd du nœud (imageID du statut, sans schéma)
	tagRef    string // « dépôt:tag » de l'image demandée ; vide si elle n'est donnée que par condensat
	namespace string
	secrets   []string
}

// InCluster renvoie un client qui utilise le compte de service du pod. Hors cluster,
// ARGONIS_KUBE_API, ARGONIS_KUBE_TOKEN_FILE et ARGONIS_KUBE_CA_FILE le remplacent.
func InCluster() (*Client, error) {
	base := os.Getenv("ARGONIS_KUBE_API")
	tokenFile := envOr("ARGONIS_KUBE_TOKEN_FILE", filepath.Join(saDir, "token"))
	caFile := envOr("ARGONIS_KUBE_CA_FILE", filepath.Join(saDir, "ca.crt"))
	if base == "" {
		host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
		if host == "" || port == "" {
			return nil, errors.New("pas dans un cluster Kubernetes (définissez ARGONIS_KUBE_API pour en viser un)")
		}
		base = "https://" + net.JoinHostPort(host, port)
	}
	pool := x509.NewCertPool()
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("certificat du cluster : %w", err)
	}
	pool.AppendCertsFromPEM(ca)
	if _, err := os.ReadFile(tokenFile); err != nil {
		return nil, fmt.Errorf("jeton du compte de service : %w", err)
	}
	return &Client{
		base: strings.TrimRight(base, "/"), caID: caIdentity(ca),
		// Le jeton d'un pod est renouvelé : relu à chaque requête.
		token: func() string { b, _ := os.ReadFile(tokenFile); return strings.TrimSpace(string(b)) },
		http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		}},
		pulls:  map[string]pull{},
		secret: map[string]authn.Keychain{},
	}, nil
}

// WithClientCert ouvre un client sur un cluster distant (k3s dans une VM) avec le
// certificat client de son kubeconfig, ou un jeton. serverName est un nom présent dans le
// certificat du serveur (« 127.0.0.1 » pour k3s) : l'adresse de la VM n'y figure pas toujours.
func WithClientCert(base string, ca, cert, key []byte, token, serverName string) (*Client, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("certificat du cluster illisible")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: serverName}
	if len(cert) > 0 {
		kp, err := tls.X509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("certificat client : %w", err)
		}
		cfg.Certificates = []tls.Certificate{kp}
	}
	return &Client{
		base:   strings.TrimRight(base, "/"),
		caID:   caIdentity(ca),
		token:  func() string { return token },
		http:   &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}},
		pulls:  map[string]pull{},
		secret: map[string]authn.Keychain{},
	}, nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// podPageSize : pods demandés par page. Une API lente (VM chargée, etcd) répond mieux à
// de petites pages qu'à une seule requête de 500 pods.
const podPageSize = 100

// timeoutError : l'API n'a pas répondu dans le délai, deux fois de suite. Le texte brut de
// net/http (« Client.Timeout exceeded while awaiting headers ») ne dit pas ce qui a lâché.
type timeoutError struct {
	base string
	err  error
}

func (e *timeoutError) Error() string {
	return "l'API Kubernetes de " + e.base + " ne répond pas dans le délai (deux essais)"
}
func (e *timeoutError) Unwrap() error { return e.err }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// getJSON lit un objet de l'API. Un délai dépassé est réessayé une fois (jamais une erreur
// HTTP, ni une annulation du contexte).
func (c *Client) getJSON(ctx context.Context, path string, q url.Values, out any) error {
	return c.getAs(ctx, path, q, "application/json", out)
}

// metaOnly demande une liste réduite aux métadonnées (PartialObjectMetadataList, même forme
// metadata.continue / items[].metadata) : rien de la spécification, variables d'environnement
// comprises, ne transite. Un serveur qui ne la connaît pas rend la liste entière.
const metaOnly = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1, application/json"

func (c *Client) getAs(ctx context.Context, path string, q url.Values, accept string, out any) error {
	err := c.getJSONOnce(ctx, path, q, accept, out)
	if err != nil && isTimeout(err) && ctx.Err() == nil {
		if err = c.getJSONOnce(ctx, path, q, accept, out); err != nil && isTimeout(err) {
			return &timeoutError{base: c.base, err: err}
		}
	}
	return err
}

func (c *Client) getJSONOnce(ctx context.Context, path string, q url.Values, accept string, out any) error {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return err
	}
	if t := c.token(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	req.Header.Set("Accept", accept)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &statusError{path, resp.StatusCode}
	}
	return json.Unmarshal(raw, out)
}

// statusError : l'API a répondu autre chose que 200.
type statusError struct {
	path string
	code int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("kubernetes %s : HTTP %d", e.path, e.code)
}

// ---- Objets utilisés ----

type meta struct {
	Name        string            `json:"name"`
	Namespace   string            `json:"namespace"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	Owners      []owner           `json:"ownerReferences"`
	Created     string            `json:"creationTimestamp"` // RFC 3339 : se trie comme du texte
}

type owner struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller bool   `json:"controller"`
}

type podList struct {
	Items    []pod `json:"items"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

// pod est un pod tel que l'API le décrit, réduit aux champs lus.
type pod struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Containers []struct {
			Name, Image   string
			Command, Args []string
			Ports         []podPort `json:"ports"`
		} `json:"containers"`
		ImagePullSecrets []struct{ Name string } `json:"imagePullSecrets"`
		NodeName         string                  `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase             string `json:"phase"`
		ContainerStatuses []struct {
			Name        string                     `json:"name"`
			ImageID     string                     `json:"imageID"`
			ContainerID string                     `json:"containerID"`
			State       map[string]json.RawMessage `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// containerStatus : l'image réellement exécutée par un conteneur du pod et son état.
type containerStatus struct{ id, state, containerID, reason string }

// statuses indexe l'état des conteneurs par nom (« waiting » tant qu'aucun n'est donné).
func (p *pod) statuses() map[string]containerStatus {
	out := map[string]containerStatus{}
	for _, s := range p.Status.ContainerStatuses {
		state := "waiting"
		for k := range s.State {
			state = k
		}
		_, cid, _ := strings.Cut(s.ContainerID, "://") // « containerd://… », « docker://… »
		var w struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(s.State["waiting"], &w) // absent : pas en attente
		out[s.Name] = containerStatus{s.ImageID, state, cid, w.Reason}
	}
	return out
}

type serviceList struct {
	Items []service `json:"items"`
}

type service struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
		Ports    []struct {
			Port       int    `json:"port"`
			NodePort   int    `json:"nodePort"`
			TargetPort any    `json:"targetPort"`
			Protocol   string `json:"protocol"`
		} `json:"ports"`
		ExternalIPs []string `json:"externalIPs"`
	} `json:"spec"`
	Status struct {
		LoadBalancer struct {
			Ingress []lbIngress `json:"ingress"`
		} `json:"loadBalancer"`
	} `json:"status"`
}

// ports : les publications d'un Service LoadBalancer ou NodePort.
func (s *service) ports() []string {
	out := make([]string, 0, len(s.Spec.Ports))
	for _, p := range s.Spec.Ports {
		out = append(out, "0.0.0.0:"+strconv.Itoa(cmp.Or(p.NodePort, p.Port))+"->"+fmt.Sprint(p.TargetPort)+"/"+cmp.Or(strings.ToLower(p.Protocol), "tcp"))
	}
	return out
}

var (
	hashSuffix = regexp.MustCompile(`-[a-z0-9]{5,10}$`)
	jobSuffix  = regexp.MustCompile(`-\d{6,}$`)
)

// workload donne le nom de la charge de travail qui porte le pod (Deployment,
// StatefulSet, DaemonSet, CronJob), ou le nom du pod à défaut.
// Labels synthétiques posés par le connecteur : la charge de travail (« Deployment/web ») et
// le conteneur, pour que les actions donnent la bonne commande (voir collector.DeployOf).
const (
	WorkloadLabel  = "argonis.io/workload"
	ContainerLabel = "argonis.io/container"
	ClusterLabel   = "argonis.io/cluster"
	// PullSecretsLabel : les imagePullSecrets du pod, « nom,nom » (les noms seuls, jamais leur
	// contenu) : le geste d'une image refusée par son registre les nomme pour rbac.pullSecrets.
	PullSecretsLabel = "argonis.io/pull-secrets" //nolint:gosec // un nom de label, pas un secret
	// HelmChartLabel : « espace/nom » de l'objet HelmChart de k3s qui pose la release du pod.
	HelmChartLabel = "argonis.io/helmchart"
	// helmChartJobLabel : le label des Jobs du contrôleur Helm de k3s (le nom de l'objet).
	helmChartJobLabel = "helmcharts.helm.cattle.io/chart"
)

// workloadKind : le genre de la charge de travail qui porte le pod.
func workloadKind(m meta) string {
	for _, o := range m.Owners {
		switch o.Kind {
		case "ReplicaSet":
			return kindDeployment
		case kindJob:
			if jobSuffix.MatchString(o.Name) {
				return "CronJob"
			}
			return kindJob
		case kindStatefulSet, kindDaemonSet, "ReplicationController":
			return o.Kind
		}
	}
	return "Pod"
}

func workload(m meta) string {
	for _, o := range m.Owners {
		switch o.Kind {
		case "ReplicaSet":
			return hashSuffix.ReplaceAllString(o.Name, "")
		case kindJob:
			return jobSuffix.ReplaceAllString(o.Name, "")
		case kindStatefulSet, kindDaemonSet, "ReplicationController":
			return o.Name
		}
	}
	return m.Name
}

// Containers liste les conteneurs du cluster, un par couple (charge de travail, conteneur).
func (c *Client) Containers(ctx context.Context) ([]docker.Container, error) {
	c.mu.Lock()
	c.warnings = nil
	// Les secrets de registre sont relus à chaque tour : un droit accordé depuis (rbac.pullSecrets)
	// ou un mot de passe changé vaut dès l'analyse suivante, sans relancer le collecteur.
	c.secret = map[string]authn.Keychain{}
	c.yielded = false
	c.mu.Unlock()
	if c.YieldToCluster {
		if reader := c.clusterReader(ctx); reader != "" {
			c.warn("pods de ce nœud non rapportés : le cluster est déjà lu en entier par Argonis dans le pod " + reader +
				" (ARGONIS_K3S=true pour les rapporter quand même)")
			c.mu.Lock()
			c.yielded = true
			c.mu.Unlock()
			return nil, nil
		}
	}
	pods, err := c.pods(ctx)
	if err != nil {
		return nil, err
	}
	nodes := c.readNodeAddrs(ctx) // facultatif : sans droit, les adresses des publications restent inconnues
	owners := &ownerReader{c: c, kinds: map[string]map[string]meta{}}
	sc := podScan{
		c:       c,
		owners:  owners,
		cluster: c.ClusterName(),
		svcs:    c.services(ctx, nodes), // facultatif : sans droit, aucune exposition n'est signalée
		nodes:   nodes,
		wlabels: c.workloadLabels(ctx, owners), // facultatif aussi : Flux et Helm étiquettent la charge de travail, pas le pod
		pulls:   map[string]pull{},
		seen:    map[string]int{},
	}
	var done []*pod // pods de CronJob terminés : la tâche entre deux exécutions
	for i := range pods {
		p := &pods[i]
		if c.ignored(p.Metadata.Namespace) {
			continue
		}
		if p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			// Un Job fini ne tourne plus : rien à corriger. Un CronJob, lui, repartira avec la
			// même image : sans ses pods terminés, sa cible n'existerait que pendant ses
			// exécutions et apparaîtrait puis disparaîtrait d'un tour à l'autre.
			if workloadKind(p.Metadata) == "CronJob" {
				done = append(done, p)
			}
			continue
		}
		sc.pod(ctx, p)
	}
	// Le plus récent d'abord (son image est celle de la prochaine exécution) ; un pod en cours
	// a déjà pris la place.
	sort.SliceStable(done, func(i, j int) bool { return done[i].Metadata.Created > done[j].Metadata.Created })
	for _, p := range done {
		sc.finished = true
		sc.pod(ctx, p)
	}
	sort.Slice(sc.out, func(i, j int) bool { return sc.out[i].Name < sc.out[j].Name })
	c.mu.Lock()
	c.pulls = sc.pulls
	c.mu.Unlock()
	return sc.out, nil
}

// pods lit tous les pods, page par page.
func (c *Client) pods(ctx context.Context) ([]pod, error) {
	var all []pod
	q := url.Values{"limit": {strconv.Itoa(podPageSize)}}
	if c.NodeName != "" {
		q.Set("fieldSelector", "spec.nodeName="+c.NodeName)
	}
	for {
		var page podList
		if err := c.getJSON(ctx, "/api/v1/pods", q, &page); err != nil {
			return nil, fmt.Errorf("kubernetes : liste des pods : %w", err)
		}
		all = append(all, page.Items...)
		if page.Metadata.Continue == "" {
			return all, nil
		}
		q.Set("continue", page.Metadata.Continue)
	}
}

// StateScheduled : état d'un CronJob entre deux exécutions (son dernier pod est terminé). Il
// n'est pas arrêté : ses failles comptent (voir relevance.Stopped).
const StateScheduled = "scheduled"

// podScan accumule les conteneurs des pods et les images à télécharger.
type podScan struct {
	c       *Client
	cluster string
	svcs    []exposedService
	nodes   nodeAddrs // adresses des nœuds (exposure.go)
	wlabels map[string]map[string]string
	owners  *ownerReader
	pulls   map[string]pull
	seen    map[string]int // nom → position dans out
	out     []docker.Container
	// finished : les pods suivants sont ceux, terminés, d'un CronJob ; sa cible est
	// « scheduled » (en attente de sa prochaine exécution), pas arrêtée.
	finished bool
}

// pod ajoute les conteneurs d'un pod ; les répliques d'une même charge de travail n'en
// font qu'un.
func (sc *podScan) pod(ctx context.Context, p *pod) {
	ns := p.Metadata.Namespace
	wl := workload(p.Metadata)
	kind := workloadKind(p.Metadata)
	own := strings.EqualFold(p.Metadata.Annotations[OwnAnnotation], "true")
	secrets := make([]string, 0, len(p.Spec.ImagePullSecrets))
	for _, s := range p.Spec.ImagePullSecrets {
		secrets = append(secrets, s.Name)
		sc.c.pullSecret(ctx, ns, s.Name) // en cache : lu une fois par secret
	}
	status := p.statuses()
	ports, addrs := publication(sc.svcs, sc.nodes, p)
	for _, ct := range p.Spec.Containers {
		st := status[ct.Name]
		digest := digestOf(st.id)
		if digest == "" {
			sc.unpulled(p, wl, ct.Image, st.reason) // image pas encore téléchargée par le nœud
			continue
		}
		nm := ns + "/" + wl
		if len(p.Spec.Containers) > 1 {
			nm += "/" + ct.Name
		}
		if i, ok := sc.seen[nm]; ok {
			// Réplique : même cible, mais son conteneur est aussi à ce moteur (voir RuntimeIDs).
			if !sc.finished {
				sc.out[i].RuntimeIDs = appendID(sc.out[i].RuntimeIDs, st.containerID)
			}
			continue
		}
		state, ids := st.state, appendID(nil, st.containerID)
		if sc.finished {
			state, ids = StateScheduled, nil // plus de processus : rien à rapprocher au moteur
		}
		sc.seen[nm] = len(sc.out)
		sc.pulls[digest] = pull{ref: pullRef(st.id, ct.Image), local: localRef(st.id), tagRef: tagRefOf(ct.Image), namespace: ns, secrets: secrets}
		sc.out = append(sc.out, docker.Container{
			Name: nm, Image: ct.Image, ImageID: digest, Digest: registryDigest(st.id), State: state, Own: own,
			PublicPorts: ports, Addresses: addrs,
			Labels: sc.labels(ctx, p, kind+"/"+wl, ct.Name), Pod: true, RuntimeIDs: ids,
			Command: ct.Command, Args: ct.Args,
		})
	}
}

// pullFailures : les raisons d'attente d'un conteneur dont le nœud n'arrive pas à tirer l'image.
var pullFailures = []string{"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}

// unpulled : un conteneur dont le nœud n'a pas pu tirer l'image n'a rien à analyser, mais la
// charge existe : un avertissement le dit (une fois par charge de travail), au lieu de la taire.
func (sc *podScan) unpulled(p *pod, wl, image, reason string) {
	if !slices.Contains(pullFailures, reason) {
		return // pas encore tirée : le tour suivant la verra
	}
	key := "unpulled|" + p.Metadata.Namespace + "/" + wl + "|" + image
	if _, ok := sc.seen[key]; ok {
		return
	}
	sc.seen[key] = -1
	sc.c.warn(fmt.Sprintf("%s/%s : image %s non tirée par le nœud (%s) : la charge ne tourne pas et n'est pas analysée (kubectl -n %s describe pod %s)",
		p.Metadata.Namespace, wl, image, reason, p.Metadata.Namespace, p.Metadata.Name))
}

// labels : ceux du projet, complétés par ceux de la charge de travail (« Genre/nom »), et les
// labels synthétiques du connecteur.
func (sc *podScan) labels(ctx context.Context, p *pod, wl, container string) map[string]string {
	ns := p.Metadata.Namespace
	kind, wlName, _ := strings.Cut(wl, "/")
	labels := projectLabels(ns, p.Metadata.Labels, p.Metadata.Annotations)
	for k, v := range sc.wlabels[ns+"/"+kind+"/"+wlName] {
		if _, ok := labels[k]; !ok {
			labels[k] = v
		}
	}
	inherit(labels, sc.owners.labels(ctx, p.Metadata)) // pod posé directement par un opérateur (CloudNativePG)
	labels[WorkloadLabel] = wl
	labels[ContainerLabel] = container
	if len(p.Spec.ImagePullSecrets) > 0 {
		names := make([]string, 0, len(p.Spec.ImagePullSecrets))
		for _, s := range p.Spec.ImagePullSecrets {
			names = append(names, s.Name)
		}
		labels[PullSecretsLabel] = strings.Join(names, ",")
	}
	if sc.cluster != "" {
		labels[ClusterLabel] = sc.cluster
	}
	return labels
}

// appendID ajoute un identifiant de conteneur s'il est connu.
func appendID(ids []string, id string) []string {
	if id == "" {
		return ids
	}
	return append(ids, id)
}

// readerPod : un pod candidat « Argonis qui lit tout le cluster », réduit aux champs vérifiés.
type readerPod struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		ServiceAccountName string `json:"serviceAccountName"`
		Containers         []struct {
			Image string `json:"image"`
			Env   []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"env"`
		} `json:"containers"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// officialImage : le dépôt de l'image d'Argonis, sur ghcr.io ou un miroir qui garde son chemin.
const officialImage = "lightinn/argonis"

// ClusterName rend le nom du cluster : Cluster s'il est réglé, sinon une identité tirée de
// son autorité de certification (« k8s-1a2b3c4d ») : la même sur chaque nœud et dans chaque
// pod du cluster, stable quand on ajoute ou retire des serveurs, lue sans appel à l'API.
// "" si l'autorité est inconnue.
func (c *Client) ClusterName() string {
	if c.Cluster != "" {
		return c.Cluster
	}
	return c.caID
}

// caIdentity : l'empreinte du premier certificat d'un PEM (l'autorité du cluster), "" sans.
func caIdentity(pemData []byte) string {
	for rest := pemData; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return ""
		}
		if b.Type == "CERTIFICATE" {
			sum := sha256.Sum256(b.Bytes)
			return "k8s-" + hex.EncodeToString(sum[:4])
		}
	}
}

// clusterReader rend « espace/nom » d'un Argonis qui lit tout le cluster depuis un pod, "" s'il
// n'y en a pas ou si la liste est refusée. Un label se pose sur n'importe quel pod : il faut
// aussi l'image officielle lancée en mode cluster (ARGONIS_KUBERNETES=true), et un compte de
// service lié à un rôle de cluster, sans quoi ce pod ne lirait rien. Sur un agent, l'identité
// du kubelet ne lit pas les liaisons RBAC : le pod doit alors être dans l'espace de noms de la
// release (ClusterNamespace), où un locataire ne crée pas de pods. Depuis Kubernetes 1.32, elle
// ne liste même plus les pods hors de son nœud : la liste est refusée, et c'est le principal
// qui écarte les pods de l'agent (ingest.yieldPods).
func (c *Client) clusterReader(ctx context.Context) string {
	var l struct {
		Items []readerPod `json:"items"`
	}
	// Pas de limite : des secondaires en DaemonSet portent le même label, le lecteur du
	// cluster peut venir après eux.
	q := url.Values{"labelSelector": {"app.kubernetes.io/name=argonis"}, "fieldSelector": {"status.phase=Running"}}
	if err := c.getJSON(ctx, "/api/v1/pods", q, &l); err != nil {
		return ""
	}
	ns := cmp.Or(c.ClusterNamespace, "argonis")
	var bound map[string]bool // nil : liaisons illisibles (identité du kubelet)
	for _, p := range l.Items {
		if p.Status.Phase != "Running" || !p.clusterMode() {
			continue
		}
		if bound == nil {
			bound = c.clusterBoundAccounts(ctx)
		}
		sa := cmp.Or(p.Spec.ServiceAccountName, "default")
		if len(bound) > 0 && !bound[p.Metadata.Namespace+"/"+sa] {
			continue
		}
		if len(bound) == 0 && p.Metadata.Namespace != ns {
			continue
		}
		return p.Metadata.Namespace + "/" + p.Metadata.Name
	}
	return ""
}

// clusterMode : un conteneur du pod est l'image officielle lancée avec ARGONIS_KUBERNETES=true.
func (p *readerPod) clusterMode() bool {
	for _, ct := range p.Spec.Containers {
		repo, _, _ := strings.Cut(ct.Image, "@")
		if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
			repo = repo[:i]
		}
		if !strings.HasSuffix(repo, "/"+officialImage) {
			continue
		}
		for _, e := range ct.Env {
			if e.Name == "ARGONIS_KUBERNETES" && e.Value == "true" {
				return true
			}
		}
	}
	return false
}

// clusterBoundAccounts : les comptes de service (« espace/nom ») liés à un rôle de cluster.
// Appelée par l'Argonis d'un nœud (YieldToCluster), avec l'identité du nœud, jamais par le pod
// du chart : celui-ci n'a donc pas besoin de lire les liaisons. Liste vide si elles sont
// illisibles (identité du kubelet sur un agent) : clusterReader se rabat alors sur l'espace de
// noms de la release.
func (c *Client) clusterBoundAccounts(ctx context.Context) map[string]bool {
	var l struct {
		Items []struct {
			Subjects []struct {
				Kind      string `json:"kind"`
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"subjects"`
		} `json:"items"`
	}
	out := map[string]bool{}
	if err := c.getJSON(ctx, "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", url.Values{"limit": {"1000"}}, &l); err != nil {
		return out
	}
	for _, b := range l.Items {
		for _, s := range b.Subjects {
			if s.Kind == "ServiceAccount" {
				out[s.Namespace+"/"+s.Name] = true
			}
		}
	}
	return out
}

func (c *Client) warn(w string) {
	slog.Warn(w)
	c.mu.Lock()
	c.warnings = append(c.warnings, w)
	c.mu.Unlock()
}

// Warnings rend les problèmes non bloquants du dernier tour, à joindre au rapport.
func (c *Client) Warnings() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.warnings)
}

// NodeLocal : le client ne lit que les pods de ce nœud, qui sont aussi visibles par un
// éventuel Docker de la même machine (k3s lancé avec --docker).
func (c *Client) NodeLocal() bool { return c.NodeName != "" }

// projectLabels garde, des labels du pod, ceux qui disent à quelle application il
// appartient, et ajoute son espace de noms (voir collector.ProjectOf).
func projectLabels(ns string, labels, annotations map[string]string) map[string]string {
	out := map[string]string{"io.kubernetes.pod.namespace": ns}
	for _, k := range []string{
		"app.kubernetes.io/part-of", "app.kubernetes.io/instance", "release",
		"helm.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/namespace", "kustomize.toolkit.fluxcd.io/name",
		"helm.sh/chart", "chart", "app.kubernetes.io/managed-by", "heritage",
		"svccontroller.k3s.cattle.io/svcname", // répartiteur de k3s : aussi sur le pod, lisible d'un agent
	} {
		if v := labels[k]; v != "" {
			out[k] = v
		}
	}
	// Argo CD suit ses applications par un label, ou par une annotation selon sa configuration.
	if v := labels["argocd.argoproj.io/instance"]; v != "" {
		out["argocd.argoproj.io/instance"] = v
	} else if v := annotations["argocd.argoproj.io/tracking-id"]; v != "" {
		app, _, _ := strings.Cut(v, ":")
		out["argocd.argoproj.io/instance"] = app
	}
	return out
}

// workloadLabelKeys : les labels de la charge de travail qui disent qui la déploie.
var workloadLabelKeys = []string{
	"helm.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/namespace",
	"kustomize.toolkit.fluxcd.io/name", "kustomize.toolkit.fluxcd.io/namespace", "argocd.argoproj.io/instance",
	"helm.sh/chart", "app.kubernetes.io/managed-by",
	// k3s : appliqué par un Addon, ou répartiteur de charge intégré (voir collector/bundled.go).
	"objectset.rio.cattle.io/hash", "svccontroller.k3s.cattle.io/svcname",
}

// workloadAnnotationKeys : les annotations de la charge de travail qui disent qui la déploie,
// reprises comme des labels : le nom de la release Helm (le label instance n'est qu'une
// convention : le chart traefik y met « traefik-kube-system »), le manifeste de k3s qui l'a
// appliquée.
var workloadAnnotationKeys = []string{"meta.helm.sh/release-name", "objectset.rio.cattle.io/owner-gvk", "objectset.rio.cattle.io/owner-name"}

type workloadList struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []struct {
		Metadata meta `json:"metadata"`
	} `json:"items"`
}

// workloadLabels lit une fois par cycle les labels de déploiement des Deployments, StatefulSets
// et DaemonSets (« espace/Genre/nom »). Flux, Argo CD et Helm posent leurs labels sur la charge
// de travail : sans eux, une cible sous Flux passerait pour un manifeste appliqué à la main.
// Facultatif : sans droit de lecture (403) ou en cas d'erreur, la table est vide et le
// comportement reste celui du pod seul.
func (c *Client) workloadLabels(ctx context.Context, owners *ownerReader) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, k := range []struct{ path, kind string }{
		{"/apis/apps/v1/deployments", kindDeployment}, {"/apis/apps/v1/statefulsets", kindStatefulSet}, {"/apis/apps/v1/daemonsets", kindDaemonSet},
	} {
		for _, m := range c.workloads(ctx, k.path) {
			ls := deployLabels(m)
			inherit(ls, owners.labels(ctx, m))
			if len(ls) > 0 {
				out[m.Namespace+"/"+k.kind+"/"+m.Name] = ls
			}
		}
	}
	if charts := c.helmCharts(ctx); len(charts) > 0 {
		for _, ls := range out {
			if hc := charts[ls["meta.helm.sh/release-name"]]; hc != "" {
				ls[HelmChartLabel] = hc
			}
		}
	}
	return out
}

// helmCharts : les releases posées par un objet HelmChart de k3s, par nom de release (« espace/nom »
// de l'objet). Le contrôleur Helm de k3s installe chaque objet par un Job helm-install-<nom>, au
// label helmcharts.helm.cattle.io/chart, dans l'espace de l'objet ; la release porte le nom de
// l'objet. Rien ne le dit sur la charge de travail elle-même (relevé sur k3s v1.35.0+k3s1).
// Facultatif : sans droit de lire les Jobs, la table est vide.
func (c *Client) helmCharts(ctx context.Context) map[string]string {
	out := map[string]string{}
	for _, m := range c.workloadsSel(ctx, "/apis/batch/v1/jobs", helmChartJobLabel) {
		if chart := m.Labels[helmChartJobLabel]; chart != "" {
			out[chart] = m.Namespace + "/" + chart
		}
	}
	return out
}

// workloads lit les métadonnées d'un genre de charge de travail (100 pages au plus), et
// seulement elles (metaOnly) ; une erreur arrête la lecture sans la signaler.
func (c *Client) workloads(ctx context.Context, path string) []meta {
	return c.workloadsSel(ctx, path, "")
}

// workloadsSel : workloads, restreint aux objets d'un sélecteur de labels ("" : tous).
func (c *Client) workloadsSel(ctx context.Context, path, selector string) []meta {
	var out []meta
	q := url.Values{"limit": {"500"}}
	if selector != "" {
		q.Set("labelSelector", selector)
	}
	for range 100 {
		var l workloadList
		if err := c.getAs(ctx, path, q, metaOnly, &l); err != nil {
			break
		}
		for _, it := range l.Items {
			out = append(out, it.Metadata)
		}
		if l.Metadata.Continue == "" {
			break
		}
		q.Set("continue", l.Metadata.Continue)
	}
	return out
}

// deployLabels garde les labels qui disent qui déploie ; l'identifiant de suivi d'Argo CD
// (« app:groupe/genre:espace/nom ») tient lieu de label d'instance.
func deployLabels(m meta) map[string]string {
	ls := map[string]string{}
	for _, key := range workloadLabelKeys {
		if v := m.Labels[key]; v != "" {
			ls[key] = v
		}
	}
	for _, key := range workloadAnnotationKeys {
		if v := m.Annotations[key]; v != "" {
			ls[key] = v
		}
	}
	if v := m.Annotations["argocd.argoproj.io/tracking-id"]; v != "" && ls["argocd.argoproj.io/instance"] == "" {
		app, _, _ := strings.Cut(v, ":")
		ls["argocd.argoproj.io/instance"] = app
	}
	return ls
}

func (c *Client) ignored(ns string) bool {
	for _, n := range c.IgnoreNamespaces {
		if n == ns {
			return true
		}
	}
	return false
}

// digestOf extrait « sha256:… » de « docker.io/library/nginx@sha256:… ».
func digestOf(imageID string) string {
	if i := strings.LastIndex(imageID, "sha256:"); i >= 0 {
		return imageID[i:]
	}
	return ""
}

// pullRef donne la référence à télécharger : le condensat réellement exécuté, sur le
// dépôt de l'image demandée.
func pullRef(imageID, image string) string {
	d := digestOf(imageID)
	repo := image
	if i := strings.Index(repo, "@"); i >= 0 {
		repo = repo[:i]
	}
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	return repo + "@" + d
}

// localRef : le nom de l'image dans le containerd du nœud, tiré de l'imageID du statut
// (« docker.io/library/nginx@sha256:… », ou « sha256:… » pour une image importée).
func localRef(imageID string) string {
	if _, rest, ok := strings.Cut(imageID, "://"); ok {
		return rest
	}
	return imageID
}

// exposedService est un service LoadBalancer ou NodePort : ses pods sont joignables de l'extérieur.
type exposedService struct {
	ns       string
	selector map[string]string
	ports    []string
	addrs    []string // par où ses ports se joignent (nil : inconnu, voir exposure.go)
}

// services rend les services joignables de l'extérieur : LoadBalancer et NodePort, et ceux
// qu'une Ingress ou une route publie (le contrôleur, Traefik sous k3s, les relaie ; gateway.go).
func (c *Client) services(ctx context.Context, nodes nodeAddrs) []exposedService {
	var l serviceList
	if err := c.getJSON(ctx, "/api/v1/services", url.Values{"limit": {"1000"}}, &l); err != nil {
		return nil
	}
	var out []exposedService
	var fronts []frontService
	selectors := map[string]map[string]string{} // « espace/nom » → sélecteur, pour les Ingress et les routes
	for i := range l.Items {
		s := &l.Items[i]
		if len(s.Spec.Selector) == 0 {
			continue
		}
		selectors[s.Metadata.Namespace+"/"+s.Metadata.Name] = s.Spec.Selector
		if s.Spec.Type != "LoadBalancer" && s.Spec.Type != "NodePort" {
			continue
		}
		front := frontService{at: len(out), meta: s.Metadata, selector: s.Spec.Selector, addrs: slices.Clone(s.Spec.ExternalIPs)}
		for _, in := range s.Status.LoadBalancer.Ingress {
			front.addrs = append(front.addrs, cmp.Or(in.IP, in.Hostname))
		}
		fronts = append(fronts, front)
		out = append(out, exposedService{s.Metadata.Namespace, s.Spec.Selector, s.ports(), serviceAddrs(nodes, s.Spec.ExternalIPs, s.Status.LoadBalancer.Ingress)})
	}
	if c.KubeletIdentity { // un kubelet ne lit ni Ingress ni route
		return out
	}
	routed, open := c.gateways(ctx, selectors)
	openFronts(out, fronts, open)
	return slices.Concat(out, c.ingresses(ctx, selectors), routed, c.ingressRoutes(ctx, selectors))
}

type ingressBackend struct {
	Service struct {
		Name string `json:"name"`
	} `json:"service"`
}

type ingressList struct {
	Items []ingress `json:"items"`
}

type ingress struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		DefaultBackend *ingressBackend   `json:"defaultBackend"`
		TLS            []json.RawMessage `json:"tls"`
		Rules          []struct {
			Host string `json:"host"`
			HTTP struct {
				Paths []struct {
					Backend ingressBackend `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
}

// backends rend les couples (hôte, service) qu'un Ingress publie ; « * » pour le service par défaut.
func (in *ingress) backends() [][2]string {
	var out [][2]string
	if b := in.Spec.DefaultBackend; b != nil {
		out = append(out, [2]string{"*", b.Service.Name})
	}
	for _, r := range in.Spec.Rules {
		host := r.Host
		if host == "" {
			host = "*"
		}
		for _, p := range r.HTTP.Paths {
			out = append(out, [2]string{host, p.Backend.Service.Name})
		}
	}
	return out
}

// ingresses rend, pour chaque Ingress, les services qu'il publie, avec un port lisible
// (« 0.0.0.0:443->app.example.com (Ingress web) »). Facultatif : sans droit de lecture, rien.
func (c *Client) ingresses(ctx context.Context, selectors map[string]map[string]string) []exposedService {
	var l ingressList
	if err := c.getJSON(ctx, "/apis/networking.k8s.io/v1/ingresses", url.Values{"limit": {"1000"}}, &l); err != nil {
		return nil
	}
	var out []exposedService
	for i := range l.Items {
		in := &l.Items[i]
		ns, port := in.Metadata.Namespace, "80"
		if len(in.Spec.TLS) > 0 {
			port = "443"
		}
		for _, b := range in.backends() {
			if sel := selectors[ns+"/"+b[1]]; sel != nil {
				out = append(out, exposedService{ns, sel, []string{"0.0.0.0:" + port + "->" + b[0] + " (Ingress " + in.Metadata.Name + ")"}, nil})
			}
		}
	}
	return out
}

// publication : les ports publiés d'un pod (par ses Services, ses hostPorts) et les adresses par
// lesquelles ils se joignent ; nil dès que celles d'une publication sont inconnues.
func publication(svcs []exposedService, nodes nodeAddrs, p *pod) (ports, addrs []string) {
	known := true
	add := func(ps, as []string) {
		for _, port := range ps {
			if !slices.Contains(ports, port) {
				ports = append(ports, port)
			}
		}
		known = known && as != nil
		addrs = append(addrs, as...)
	}
	for _, s := range svcs {
		if s.ns == p.Metadata.Namespace && selects(s.selector, p.Metadata.Labels) {
			add(s.ports, s.addrs)
		}
	}
	if hp, ha := p.hostPorts(nodes); len(hp) > 0 {
		add(hp, ha)
	}
	if !known || len(ports) == 0 {
		return ports, nil
	}
	return ports, cleanAddrs(addrs)
}

// selects : le sélecteur d'un service désigne un pod portant ces labels.
func selects(selector, labels map[string]string) bool {
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// ErrImageMissing : ni le condensat exécuté ni le tag de l'image ne sont dans le registre.
var ErrImageMissing = scanerr.ErrMissing

// tagRefOf renvoie « dépôt:tag » quand l'image se désigne par un tag, « » sinon (condensat
// seul, ou pas de tag : « localhost:5000/app » ne porte qu'un port).
func tagRefOf(image string) string {
	if strings.Contains(image, "@") {
		return ""
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image
	}
	return ""
}

func notFound(err error) bool {
	var te *transport.Error
	return errors.As(err, &te) && te.StatusCode == http.StatusNotFound
}

// fetch télécharge l'image désignée par refStr, avec les identifiants du pod.
func (c *Client) fetch(ctx context.Context, refStr string, p pull) (v1.Image, name.Reference, error) {
	ref, err := name.ParseReference(refStr)
	if err != nil {
		return nil, nil, err
	}
	arch := c.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	img, err := remote.Image(ref, remote.WithContext(ctx),
		remote.WithAuthFromKeychain(c.keychain(ctx, p)),
		remote.WithPlatform(v1.Platform{OS: "linux", Architecture: arch}))
	return img, ref, err
}

// SaveImage télécharge l'image (par son condensat) depuis son registre et l'écrit en
// archive tar dans dir, comme le ferait « docker save ». Si le condensat n'existe plus
// (tag repoussé, nettoyage du registre), elle retombe sur le tag : l'image analysée peut
// alors différer de celle qui tourne.
func (c *Client) SaveImage(ctx context.Context, imageID, dir string) (string, error) {
	c.mu.Lock()
	p, ok := c.pulls[imageID]
	c.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("image %s inconnue du cluster", imageID)
	}
	var localErr error
	if c.Local != nil && p.local != "" {
		path, err := c.saveLocal(ctx, p.local, dir)
		if err == nil {
			return path, nil
		}
		localErr = err
		slog.Warn("export depuis le containerd du nœud impossible, téléchargement depuis le registre", "image", p.local, "err", err)
	}
	path, err := c.saveRemote(ctx, p, dir)
	if err != nil && localErr != nil {
		return "", fmt.Errorf("%w (export local : %w)", err, localErr)
	}
	return path, err
}

// saveLocal exporte l'image depuis le magasin du nœud dans un fichier de dir.
func (c *Client) saveLocal(ctx context.Context, ref, dir string) (string, error) {
	f, err := os.CreateTemp(dir, "kube-*.tar")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	arch := c.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if err := c.Local.Export(ctx, ref, arch, path); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	return path, nil
}

// saveRemote télécharge l'image depuis son registre (condensat, sinon tag).
func (c *Client) saveRemote(ctx context.Context, p pull, dir string) (string, error) {
	img, ref, err := c.fetch(ctx, p.ref, p)
	if err != nil && notFound(err) {
		if p.tagRef == "" {
			return "", fmt.Errorf("%w : %s (retirée du registre, nettoyée ou chargée à la main) : %w", ErrImageMissing, p.ref, err)
		}
		slog.Warn("condensat absent du registre, analyse du tag actuel, qui peut différer de l'image exécutée", "image", p.ref, "tag", p.tagRef)
		var terr error
		img, ref, terr = c.fetch(ctx, p.tagRef, p)
		if terr != nil && notFound(terr) {
			return "", fmt.Errorf("%w : %s (retirée du registre, nettoyée ou chargée à la main) : %w", ErrImageMissing, p.ref, err)
		}
		err = terr
	}
	if err != nil {
		if denied(err) {
			return "", fmt.Errorf("%w : refus d'accès de %s : aucun identifiant accepté (imagePullSecrets, registries.yaml de k3s ou ~/.docker/config.json) pour %s : %w", scanerr.ErrDenied, registryOf(p.ref), p.ref, err)
		}
		if limited(err) {
			return "", fmt.Errorf("%w : %s pour %s : %w", scanerr.ErrRateLimited, registryOf(p.ref), p.ref, err)
		}
		return "", fmt.Errorf("téléchargement de %s : %w", p.ref, err)
	}
	f, err := os.CreateTemp(dir, "kube-*.tar")
	if err != nil {
		return "", err
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	if err := tarball.WriteToFile(path, ref, img); err != nil {
		return "", errors.Join(err, os.Remove(path))
	}
	return path, nil
}

// keychain regroupe les identifiants des imagePullSecrets du pod (s'il est permis de les
// lire), puis ceux de l'environnement.
func (c *Client) keychain(ctx context.Context, p pull) authn.Keychain {
	var kcs []authn.Keychain
	for _, s := range p.secrets {
		if kc := c.pullSecret(ctx, p.namespace, s); kc != nil {
			kcs = append(kcs, kc)
		}
	}
	files := c.RegistriesFiles
	if len(files) == 0 {
		files = bump.RegistriesFiles
	}
	// Ordre : secrets du pod, registries.yaml du nœud, identifiants vus sur d'autres pods, fichiers de cet hôte,
	// puis l'environnement (~/.docker/config.json).
	if c.Registries != nil {
		kcs = append(kcs, c.Registries) // ce que containerd utilise réellement sur ce nœud
	}
	kcs = append(kcs, learned, bump.RegistriesKeychain(files...), authn.DefaultKeychain)
	return authn.NewMultiKeychain(kcs...)
}

// registryOf donne l'hôte du registre d'une référence d'image.
func registryOf(ref string) string {
	if r, err := name.ParseReference(ref); err == nil {
		return r.Context().RegistryStr()
	}
	return ref
}

func denied(err error) bool {
	var te *transport.Error
	return errors.As(err, &te) && (te.StatusCode == http.StatusUnauthorized || te.StatusCode == http.StatusForbidden)
}

// limited : le registre limite les téléchargements (Docker Hub sans compte : 100 en 6 heures).
func limited(err error) bool {
	var te *transport.Error
	return errors.As(err, &te) && te.StatusCode == http.StatusTooManyRequests
}

type dockerConfig struct {
	Auths map[string]struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Auth     string `json:"auth"`
	} `json:"auths"`
}

type secretKeychain map[string]authn.AuthConfig

func (k secretKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	for _, key := range []string{r.RegistryStr(), "https://" + r.RegistryStr(), "https://" + r.RegistryStr() + "/v1/"} {
		if a, ok := k[key]; ok {
			return authn.FromConfig(a), nil
		}
	}
	if r.RegistryStr() == name.DefaultRegistry {
		for _, key := range []string{"docker.io", "https://index.docker.io/v1/"} {
			if a, ok := k[key]; ok {
				return authn.FromConfig(a), nil
			}
		}
	}
	return authn.Anonymous, nil
}

func (c *Client) pullSecret(ctx context.Context, ns, nm string) authn.Keychain {
	key := ns + "/" + nm
	c.mu.Lock()
	kc, ok := c.secret[key]
	c.mu.Unlock()
	if ok {
		return kc
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := c.getJSON(ctx, "/api/v1/namespaces/"+url.PathEscape(ns)+"/secrets/"+url.PathEscape(nm), nil, &s); err != nil {
		c.mu.Lock()
		c.secret[key] = nil
		c.mu.Unlock()
		return nil
	}
	raw, _ := base64.StdEncoding.DecodeString(s.Data[".dockerconfigjson"])
	var cfg dockerConfig
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	sk := secretKeychain{}
	for host, a := range cfg.Auths {
		ac := authn.AuthConfig{Username: a.Username, Password: a.Password}
		if a.Auth != "" && ac.Username == "" {
			if b, err := base64.StdEncoding.DecodeString(a.Auth); err == nil {
				ac.Username, ac.Password, _ = strings.Cut(string(b), ":")
			}
		}
		sk[host] = ac
	}
	c.mu.Lock()
	c.secret[key] = sk
	c.mu.Unlock()
	learned.add(key, sk)
	return sk
}

// learned garde les identifiants de registre lus dans les imagePullSecrets, pour que la
// surveillance des versions lise aussi les tags d'un registre privé (Harbor…). Ils restent
// en mémoire du collecteur, jamais en base.
var learned = &learnedKeychain{m: map[string]authn.Keychain{}}

type learnedKeychain struct {
	mu sync.Mutex
	m  map[string]authn.Keychain
}

func (l *learnedKeychain) add(key string, kc authn.Keychain) {
	l.mu.Lock()
	l.m[key] = kc
	l.mu.Unlock()
}

func (l *learnedKeychain) Resolve(r authn.Resource) (authn.Authenticator, error) {
	l.mu.Lock()
	keys := make([]string, 0, len(l.m))
	for k := range l.m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // ordre stable : une map Go n'en a pas, et le premier identifiant gagne
	kcs := make([]authn.Keychain, 0, len(keys))
	for _, k := range keys {
		kcs = append(kcs, l.m[k])
	}
	l.mu.Unlock()
	return authn.NewMultiKeychain(kcs...).Resolve(r)
}

// PullSecrets renvoie les identifiants appris des imagePullSecrets des pods.
func PullSecrets() authn.Keychain { return learned }

// Littéraux du paquet, nommés une fois.
const (
	kindJob         = "Job"         // ressource Job
	kindDaemonSet   = "DaemonSet"   // ressource DaemonSet
	kindStatefulSet = "StatefulSet" // ressource StatefulSet
	kindDeployment  = "Deployment"  // ressource Deployment
)

// registryDigest : le condensat de registre d'un imageID de pod (« docker.io/x/y@sha256:… »),
// "" quand il n'en porte pas (image importée dans le nœud, « sha256:… » seul).
func registryDigest(imageID string) string {
	repo, dg, ok := strings.Cut(imageID, "@")
	if !ok || repo == "" || strings.HasSuffix(repo, "://") || !strings.HasPrefix(dg, "sha256:") {
		return ""
	}
	return dg
}
