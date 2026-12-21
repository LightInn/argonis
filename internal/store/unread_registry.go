package store

import (
	"cmp"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Des images de pods refusées par leur registre. La marche à suivre dépend de la façon dont
// Argonis lit le cluster : le pod du chart ne voit pas registries.yaml des nœuds, il lit les
// imagePullSecrets que rbac.pullSecrets lui ouvre ; Argonis en service sur un nœud lit
// registries.yaml, comme containerd.
//
// Aucune commande proposée n'écrit dans un fichier existant ni ne remplace une valeur sans la
// montrer d'abord : registries.yaml n'a qu'une clé configs, et en ajouter une seconde (tee -a)
// ferait perdre au nœud les identifiants qu'il a déjà.

// kubeDeniedHow : la marche à suivre et la commande pour des pods refusés par leur registre.
func kubeDeniedHow(c *ActionUnread, steps []string) ([]string, string) {
	if c.Chart {
		return chartDeniedHow(c, steps)
	}
	dir, service := "/etc/rancher/k3s", report.ManagerK3s
	if c.Distro == report.ManagerRKE2 {
		dir, service = "/etc/rancher/rke2", "rke2-server"
	}
	if c.Agent {
		service = c.Distro + "-agent"
		if c.Distro == "" {
			service = "k3s-agent"
		}
	}
	file := dir + "/registries.yaml"
	steps = append(steps,
		"Argonis lit, sur ce nœud, "+file+" comme containerd : y déclarer le registre sous la section configs. Le fichier n'a qu'une clé configs : s'il en a déjà une, ajouter le registre dedans, jamais une seconde clé configs, qui remplacerait la première et ferait perdre au nœud ses identifiants.",
		"Ligne à ajouter sous configs : \""+c.Registry+"\": {auth: {username: \"<compte>\", password: \"<jeton>\"}}",
		"Puis redémarrer le service ("+service+" sur ce nœud) : containerd et Argonis relisent le fichier. Sur chaque nœud qui exécute ces pods.")
	if c.Distro == "" {
		steps = append(steps, "Sur RKE2 : /etc/rancher/rke2/registries.yaml, services rke2-server et rke2-agent.")
	}
	return steps, "sudoedit " + file + "\nsudo systemctl restart " + service
}

// chartDeniedHow : Argonis lit le cluster par le chart. D'abord le compte en lecture du registre
// donné au chart (registry.existingSecret) : aucun droit sur les secrets des équipes, et rien à
// refaire quand un espace de noms apparaît. Ensuite, les imagePullSecrets que citent les pods
// (rbac.pullSecrets), une entrée par espace de noms.
func chartDeniedHow(c *ActionUnread, steps []string) ([]string, string) {
	reg := cmp.Or(c.Registry, "<registre>")
	steps = append(steps,
		"Argonis tourne ici dans le cluster (chart) : il ne voit pas registries.yaml des nœuds. Le plus simple : donner ce compte au chart, dans un Secret de son espace de noms (registry.existingSecret). "+
			"Il sert à toutes les images de ce registre, de tous les espaces de noms, y compris ceux créés plus tard, sans aucun droit sur les secrets des équipes.",
		"Ce que ce compte ouvre : toutes les images que ses droits atteignent sur "+reg+", pas seulement celles qui tournent ; quiconque lit les secrets de l'espace de noms d'Argonis (ou entre dans son pod) peut s'en servir. D'où un compte à lui, en lecture seule, limité aux projets qui tournent dans ce cluster.",
		"Plusieurs registres : un seul Secret, dont le config.json liste chacun (kubectl create secret generic argonis-registre --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=config.json). Un compte ajouté au Secret est lu à l'analyse suivante ; changer de Secret relance le pod.")
	if len(c.PullSecrets) > 0 {
		steps = append(steps,
			"Autre voie, sans nouveau compte : lire les imagePullSecrets que citent ces pods ("+strings.Join(c.PullSecrets, ", ")+"), en les nommant dans rbac.pullSecrets (--set 'rbac.pullSecrets={"+strings.Join(c.PullSecrets, ",")+"}'). "+
				"--set remplace toute la liste : y garder ceux que helm get values montre déjà. Il faut une entrée par espace de noms, et un espace créé plus tard reste refusé jusqu'au helm upgrade suivant.")
	} else {
		steps = append(steps, "Autre voie : installer Argonis en service sur les nœuds, qui lit registries.yaml (docs/kubernetes.md).")
	}
	steps = append(steps, "Adapter le nom de la release et l'espace de noms s'ils ne sont pas « argonis » ; --version : celle de la colonne CHART de helm list. "+
		"Chart posé par un objet HelmChart de k3s (kubectl get helmcharts -A le montre) : mettre la valeur dans son spec.valuesContent (kubectl edit helmchart), un helm upgrade serait défait.")
	return steps, "kubectl -n argonis create secret docker-registry argonis-registre --docker-server=" + reg + " --docker-username=<compte> --docker-password=<jeton>\n" +
		"helm upgrade argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --reuse-values --version <version installée> --set registry.existingSecret=argonis-registre"
}
