package store

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// La commande kubectl est protégée (les noms viennent d'un secondaire qui peut mentir), et un
// CronJob ne se redémarre pas : un tag flottant se retélécharge à sa prochaine exécution.
func TestKubectlImageCmd(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Namespace: "prod; rm -rf /", Workload: "Deployment/web", Container: "app"}
	if got := kubectlImageCmd(d, "nginx", "1.27", "1.25"); got != `kubectl -n 'prod; rm -rf /' set image deployment/web app=nginx:1.27` {
		t.Errorf("commande : %s", got)
	}
	if got := kubectlImageCmd(d, "nginx", "", "latest"); got != `kubectl -n 'prod; rm -rf /' rollout restart deployment/web` {
		t.Errorf("redémarrage : %s", got)
	}
	cj := &report.Deploy{Runtime: report.RuntimeKube, Namespace: "prod", Workload: "CronJob/sauvegarde", Container: "app"}
	if got := kubectlImageCmd(cj, "restic", "", "latest"); got != "" {
		t.Errorf("CronJob : pas de redémarrage, %q", got)
	}
	if got := kubectlImageCmd(cj, "restic", "0.18", "0.17"); got != "kubectl -n prod set image cronjob/sauvegarde app=restic:0.18" {
		t.Errorf("CronJob, nouveau tag : %s", got)
	}
}

// Une image fixée dans les values d'une release Helm : le chart et sa version viennent du
// label helm.sh/chart, seule la valeur de l'image change.
func TestHelmImageStep(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Manager: report.ManagerHelm, Release: "boutique", Namespace: "prod", Chart: "web", ChartVersion: "1.4.0"}
	step, cmd := helmSteps(&Action{}, d, false, "1.27")
	if cmd != "helm upgrade boutique <dépôt>/web -n prod --reuse-values --version 1.4.0 --set image.tag=1.27" {
		t.Errorf("commande : %s", cmd)
	}
	if !strings.Contains(step, "release Helm boutique (chart web 1.4.0)") || !strings.Contains(step, "helm get values boutique -n prod") {
		t.Errorf("étape : %s", step)
	}
}
