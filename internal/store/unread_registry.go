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

// chartDeniedHow : Argonis lit le cluster par le chart.
func chartDeniedHow(c *ActionUnread, steps []string) ([]string, string) {
	if len(c.PullSecrets) > 0 {
		steps = append(steps,
			"Argonis tourne ici dans le cluster (chart) : il ne voit pas registries.yaml des nœuds, mais lit les imagePullSecrets des pods que rbac.pullSecrets lui ouvre. Ces pods citent : "+strings.Join(c.PullSecrets, ", ")+".",
			"--set remplace toute la liste rbac.pullSecrets : y garder ceux que helm get values montre déjà. Adapter le nom de la release et l'espace de noms s'ils ne sont pas « argonis » ; --version : celle de la colonne CHART de helm list. "+
				"Chart posé par un objet HelmChart de k3s (kubectl get helmcharts -A le montre) : ajouter la liste à son spec.valuesContent (kubectl edit helmchart), un helm upgrade serait défait.",
			"Le secret est relu à l'analyse suivante, sans relancer le pod.")
		return steps, "helm get values argonis -n argonis\nhelm upgrade argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --reuse-values --version <version installée> --set 'rbac.pullSecrets={" + strings.Join(c.PullSecrets, ",") + "}'"
	}
	steps = append(steps,
		"Argonis tourne ici dans le cluster (chart) : il ne voit pas registries.yaml des nœuds, par lequel ces pods tirent leurs images sans imagePullSecret.",
		"Soit donner aux pods un imagePullSecret (secret docker-registry dans leur espace de noms, cité dans imagePullSecrets de leur définition), puis le nommer dans rbac.pullSecrets du chart ; soit installer Argonis en service sur les nœuds, qui lit registries.yaml (docs/kubernetes.md).",
		"kubectl create refuse un secret qui existe déjà : il n'en remplace aucun.")
	return steps, "kubectl -n <espace> create secret docker-registry <nom> --docker-server=" + cmp.Or(c.Registry, "<registre>") + " --docker-username=<compte> --docker-password=<jeton>"
}
