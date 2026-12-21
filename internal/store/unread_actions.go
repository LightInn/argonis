package store

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/scanerr"
)

// La couverture (ActUnread) : ce qu'Argonis n'a pas pu lire.
//
// Une image qui ne s'analyse pas (registre privé qui refuse l'accès, image retirée, trop lourde,
// délai dépassé) devient une source sans paquets : sa cible n'a aucune faille, et un plan vide
// pourrait passer pour un parc sain. Le plan en fait un geste d'entretien, un par registre et
// par cause (par machine quand l'image n'a pas de registre à blâmer), avec la marche à suivre ;
// l'Aperçu compte ces cibles à côté de son verdict (Overview.Unread). Une source déjà lue garde
// son inventaire en cas d'échec (ReplacePackages) : seule une cible jamais lue compte ici.

// ActUnread : des cibles dont l'inventaire n'a jamais pu être lu.
const ActUnread = "unread"

// ActionUnread décrit le geste ActUnread.
type ActionUnread struct {
	Cause    string   // scanerr.Denied, Missing…
	Registry string   // registre des images ("" : groupé par machine)
	Node     string   // machine, quand le geste est groupé par machine
	Images   []string // images non lues, triées ; vide pour l'hôte
	Host     bool     // l'inventaire de la machine elle-même
	Kube     bool     // des pods Kubernetes parmi les cibles
	Error    string   // le message d'un des échecs, tel que relevé
	// Source : une source entière non lue (unread_sources.go) ; Cause vaut alors CauseSource.
	Source *ScanSource

	// Pour des pods : comment Argonis lit le cluster (kubeMode), et les imagePullSecrets des pods
	// (« espace/nom ») que le chart doit pouvoir lire.
	Chart       bool   // par le chart, dans le cluster : il ne voit pas registries.yaml
	Distro      string // k3s ou rke2, lu sur le nœud ("" : inconnu)
	Agent       bool   // nœud agent : le service est k3s-agent ou rke2-agent
	PullSecrets []string
}

// kubeMode : comment une machine lit les pods de son cluster, d'après son relevé de sources.
type kubeMode struct {
	chart  bool
	distro string
	agent  bool
}

// kubeModes : le mode de lecture de chaque machine qui lit un cluster.
func kubeModes(sources []ScanSource) map[string]kubeMode {
	out := map[string]kubeMode{}
	for _, s := range sources {
		if s.Kind != report.SourceKube {
			continue
		}
		m := kubeMode{chart: s.Kubeconfig == "" && s.Node == "", agent: kubeletIdentity(s.Kubeconfig)}
		switch {
		case strings.Contains(s.Kubeconfig, "/rancher/rke2/"):
			m.distro = report.ManagerRKE2
		case strings.Contains(s.Kubeconfig, "/rancher/k3s/"):
			m.distro = report.ManagerK3s
		}
		out[s.Reporter] = m
	}
	return out
}

// Unread : la cible n'a jamais pu être lue (échec d'inventaire, aucun paquet connu). Ses
// failles sont inconnues, pas absentes.
func (t *TargetSummary) Unread() bool { return t.SourceError != "" && t.Packages == 0 }

// Unread compte les cibles présentes jamais lues.
func (o Overview) Unread() int {
	n := 0
	for i := range o.Targets {
		if o.Targets[i].Present && o.Targets[i].Unread() {
			n++
		}
	}
	return n
}

// unreadActions ajoute un geste par registre (ou machine) et par cause d'échec.
func unreadActions(acc map[string]*actAcc, sn *snapshot) {
	modes := kubeModes(sn.sources)
	for i := range sn.targets {
		if t := &sn.targets[i]; t.Present && t.Unread() {
			unreadAdd(acc, t, modes[t.Node])
		}
	}
	for _, x := range acc {
		if x.a.Unread != nil {
			slices.Sort(x.a.Unread.Images)
			slices.Sort(x.a.Unread.PullSecrets)
		}
	}
	unreadSourceActions(acc, sn)
}

// addPullSecrets ajoute les imagePullSecrets d'un pod (« espace/nom »). Ils entrent dans une
// commande entre apostrophes (--set 'rbac.pullSecrets={…}') : seuls des noms Kubernetes passent,
// l'espace de noms d'un secondaire n'étant pas filtré à l'ingestion.
func (c *ActionUnread) addPullSecrets(d *report.Deploy) {
	if !report.ValidKubeName(d.Namespace) {
		return
	}
	for s := range strings.SplitSeq(d.PullSecrets, ",") {
		if ref := d.Namespace + "/" + s; report.ValidKubeName(s) && !slices.Contains(c.PullSecrets, ref) {
			c.PullSecrets = append(c.PullSecrets, ref)
		}
	}
}

// unreadAdd range une cible jamais lue sous son geste.
func unreadAdd(acc map[string]*actAcc, t *TargetSummary, mode kubeMode) {
	cov := unreadOf(t)
	key := ActUnread + "|" + cov.Cause + "|" + cmp.Or(cov.Registry, "machine:"+cov.Node)
	if cov.Host {
		key = ActUnread + "|host|" + t.ID
	}
	x := acc[key]
	if x == nil {
		x = &actAcc{
			a:     Action{ID: key, Kind: ActUnread, Project: cmp.Or(cov.Registry, cov.Node), Unread: &cov},
			vulns: map[string]bool{}, targets: map[string]bool{}, via: map[string]int{}, ecos: map[string]bool{},
			pkgs: map[string]bool{}, managers: map[string]bool{},
		}
		acc[key] = x
	}
	c := x.a.Unread
	c.Kube = c.Kube || cov.Kube
	if cov.Kube {
		c.Chart, c.Agent, c.Distro = c.Chart || mode.chart, c.Agent || mode.agent, cmp.Or(c.Distro, mode.distro)
		c.addPullSecrets(t.Deploy)
	}
	if name, _ := imageName(t.Image); !cov.Host && name != "" && !slices.Contains(c.Images, t.Image) {
		c.Images = append(c.Images, t.Image)
	}
	x.targets[t.ID] = true
	x.a.Targets = append(x.a.Targets, ActionTarget{ID: t.ID, Name: t.Name, Node: t.Node, Cluster: ClusterOf(t.Deploy)})
	if t.Project != "" && !slices.Contains(x.a.memberProjects, t.Project) {
		x.a.memberProjects = append(x.a.memberProjects, t.Project)
	}
}

// unreadOf : la cause d'échec d'une cible, et ce qui la groupe.
func unreadOf(t *TargetSummary) ActionUnread {
	cov := ActionUnread{Cause: scanerr.Of(t.SourceError), Node: t.Node, Error: t.SourceError, Host: t.Kind == KindHost}
	cov.Kube = t.Deploy != nil && t.Deploy.Runtime == report.RuntimeKube
	if cov.Host {
		return cov
	}
	// Un registre n'est en cause que pour une image téléchargée : un pod, ou un refus, une
	// absence, une limite ou un registre injoignable. Sinon (délai, place, export Docker), la
	// machine qui analyse.
	switch cov.Cause {
	case scanerr.Denied, scanerr.RateLimited, scanerr.Unreachable:
		cov.Registry = registryOf(t.Image)
	case scanerr.Missing:
		if cov.Kube {
			cov.Registry = registryOf(t.Image)
		}
	}
	return cov
}

// registryOf : le registre d'une image (« harbor.exemple.fr », « docker.io » sans hôte).
func registryOf(image string) string {
	name, _ := imageName(image)
	if host, _, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		return host
	}
	return "docker.io"
}

// unreadSteps : le titre, les étapes et la commande du geste, selon la cause.
func unreadSteps(a *Action) ([]string, string) {
	c := a.Unread
	if c.Source != nil {
		return sourceSteps(a)
	}
	if c.Host {
		target := ""
		if len(a.Targets) > 0 {
			target = a.Targets[0].Name
		}
		a.Title = "Paquets de " + target + " non lus : inventaire en échec"
		return []string{
			"Le collecteur n'a pas pu lire les paquets de " + target + " : ses failles sont inconnues, pas absentes.",
			"Message : " + shortError(c.Error),
			"Le journal du collecteur dit la suite ; l'inventaire est refait au prochain tour.",
		}, "sudo journalctl -u argonis-collector --since -1d -g 'inventaire'"
	}
	n := len(c.Images)
	if n == 0 {
		n = len(a.Targets)
	}
	what := strconv.Itoa(n) + " " + pluralFr(n, "image", "images")
	label := scanerr.Label(c.Cause)
	if c.Cause == scanerr.Missing && !c.Kube {
		label = "image absente de la machine"
	}
	switch {
	case c.Registry != "":
		a.Title = what + " de " + c.Registry + " " + pluralFr(n, "non analysée", "non analysées") + " : " + label
	default:
		a.Title = what + " " + pluralFr(n, "non analysée", "non analysées") + " sur " + c.Node + " : " + label
	}
	how, cmd := unreadHow(c)
	steps := make([]string, 0, len(how)+3)
	steps = append(steps, strings.TrimSpace("Ces images n'ont jamais pu être lues : leurs failles sont inconnues, pas absentes. "+imagesLine(c.Images)))
	steps = append(steps, how...)
	steps = append(steps, "Message relevé : "+shortError(c.Error), "Elles sont relues à l'analyse suivante (ou tout de suite : Analyser maintenant).")
	return steps, cmd
}

// unreadHow : la marche à suivre et la commande, par cause.
func unreadHow(c *ActionUnread) ([]string, string) {
	reg := cmp.Or(c.Registry, "le registre")
	switch c.Cause {
	case scanerr.Denied:
		steps := make([]string, 0, 6)
		steps = append(steps,
			reg+" refuse les identifiants qu'Argonis a trouvés, ou n'en reçoit aucun.",
			"Créer un compte en lecture seule sur "+reg+" : compte robot Harbor (droit pull sur le projet), jeton de déploiement GitLab (read_registry) ou jeton GitHub (read:packages).")
		if c.Kube {
			return kubeDeniedHow(c, steps)
		}
		return append(steps, "Le donner à root sur la machine : Argonis lit ~/.docker/config.json."), "sudo docker login " + c.Registry
	case scanerr.Missing:
		if !c.Kube {
			return []string{"L'image a quitté la machine pendant l'analyse (supprimée, nettoyée par docker image prune) : rien à faire si le conteneur a été recréé entre-temps."}, ""
		}
		return []string{
			"Ni le condensat qui tourne ni le tag ne sont dans " + reg + " : image retirée, nettoyée par une règle de rétention, ou chargée à la main sur le nœud.",
			"Repousser l'image, ou redéployer sur une image publiée ; revoir la rétention du registre (Harbor : Politique › Rétention des tags) pour qu'elle garde ce qui tourne.",
		}, ""
	case scanerr.RateLimited:
		return []string{
			reg + " limite les téléchargements (Docker Hub sans compte : 100 par 6 heures et par adresse).",
			"Donner un compte, même gratuit, au trousseau d'Argonis : ~/.docker/config.json de root, ou registries.yaml de k3s.",
		}, "sudo docker login"
	case scanerr.Unreachable:
		return []string{
			"Le collecteur n'a pas joint " + reg + " : nom inconnu, réseau fermé ou certificat non reconnu.",
			"Le joindre depuis la machine qui analyse ; un registre à certificat privé s'ajoute aux autorités de la machine.",
		}, "curl -sSI https://" + c.Registry + "/v2/"
	case scanerr.Timeout:
		return []string{
			"L'analyse a dépassé son délai : image trop lourde pour la mémoire du collecteur (ralenti au-delà de MemoryHigh), ou téléchargement trop lent.",
			"Donner plus de mémoire au service qui analyse (argonis-collector, ou argonis-secondary sur un secondaire ; sous Kubernetes, resources.collector.limits.memory du chart).",
		}, "sudo systemctl set-property argonis-collector MemoryHigh=2G MemoryMax=3G"
	case scanerr.TooLarge:
		return []string{
			"Plus de place pour exporter l'image dans le dossier temporaire d'Argonis (ARGONIS_TMP_DIR, /var/lib/argonis/tmp par défaut).",
			"Libérer de la place, ou pointer ARGONIS_TMP_DIR vers un disque plus grand.",
		}, "df -h /var/lib/argonis/tmp"
	}
	return []string{"Le collecteur n'a pas pu exporter ou analyser ces images ; le journal dit pourquoi."}, "sudo journalctl -u argonis-collector --since -1d -g 'image'"
}

// imagesLine : les images nommées, cinq au plus.
func imagesLine(images []string) string {
	if len(images) == 0 {
		return ""
	}
	shown := images[:min(len(images), 5)]
	line := "Images : " + strings.Join(shown, ", ")
	if more := len(images) - len(shown); more > 0 {
		line += " (et " + strconv.Itoa(more) + " de plus)"
	}
	return line + "."
}

// shortError : un message d'échec lisible sur une ligne.
func shortError(msg string) string {
	msg = strings.Join(strings.Fields(msg), " ")
	if r := []rune(msg); len(r) > 300 {
		return string(r[:300]) + "…"
	}
	return msg
}

func pluralFr(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
