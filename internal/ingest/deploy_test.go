package ingest

import (
	"strings"
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

// Les noms Incus d'un secondaire finissent dans la commande proposée : un nom qui n'en est pas
// un fait oublier le déploiement Incus, plutôt que d'écrire une commande piégée.
// Les imagePullSecrets d'un pod finissent dans une commande (rbac.pullSecrets) : seul un nom de
// secret Kubernetes passe, huit au plus.
func TestClipDeployPullSecrets(t *testing.T) {
	d := &report.Deploy{Runtime: report.RuntimeKube, Namespace: "boutique", PullSecrets: "regcred,x}; id,Majuscule,ghcr-lecture"}
	if got := clipDeploy(d); got == nil || got.PullSecrets != "regcred,ghcr-lecture" {
		t.Errorf("secrets : %+v", got)
	}
	for hc, want := range map[string]string{"kube-system/argonis": "kube-system/argonis", "kube-system/x; id": "", "argonis": "", "a/b/c": ""} {
		if got := clipDeploy(&report.Deploy{Runtime: report.RuntimeKube, HelmChart: hc}); got == nil || got.HelmChart != want {
			t.Errorf("HelmChart %q : %+v", hc, got)
		}
	}
	many := &report.Deploy{Runtime: report.RuntimeKube, Namespace: "boutique", PullSecrets: strings.Repeat("s,", 20)}
	if got := clipDeploy(many); got == nil || got.PullSecrets != strings.TrimSuffix(strings.Repeat("s,", 8), ",") {
		t.Errorf("huit secrets au plus : %+v", got)
	}
}

func TestClipDeployIncus(t *testing.T) {
	ok := &report.Deploy{Runtime: report.RuntimeIncusHost, Manager: report.ManagerIncus, Instance: "web-1", IncusProject: "prod_2"}
	if got := clipDeploy(ok); got == nil || got.Instance != "web-1" || got.IncusProject != "prod_2" {
		t.Fatalf("noms valides : %+v", got)
	}
	for name, d := range map[string]report.Deploy{
		"instance":      {Runtime: report.RuntimeIncusHost, Instance: "web; reboot"},
		"apostrophe":    {Runtime: report.RuntimeIncusHost, Instance: "web'"},
		"chiffre":       {Runtime: report.RuntimeIncusHost, Instance: "1web"},
		"projet":        {Runtime: report.RuntimeIncusHost, Instance: "web", IncusProject: "p $(id)"},
		"sans instance": {Runtime: report.RuntimeIncusHost},
		"vmid":          {Runtime: report.RuntimeProxmox, Instance: "101; reboot"},
		"vmid vide":     {Runtime: report.RuntimeProxmox},
	} {
		if got := clipDeploy(&d); got != nil {
			t.Errorf("%s : gardé %+v", name, got)
		}
	}
	if got := clipDeploy(&report.Deploy{Runtime: report.RuntimeProxmox, Manager: report.ManagerProxmox, Instance: "101"}); got == nil || got.Instance != "101" {
		t.Errorf("Proxmox : %+v", got)
	}
	// Le type d'instance ne garde que les deux valeurs connues.
	if got := clipDeploy(&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web", InstanceType: report.InstanceContainer}); got == nil || got.InstanceType != report.InstanceContainer {
		t.Errorf("conteneur Incus : %+v", got)
	}
	if got := clipDeploy(&report.Deploy{Runtime: report.RuntimeIncusHost, Instance: "web", InstanceType: "vm; reboot"}); got == nil || got.InstanceType != "" {
		t.Errorf("type inconnu : %+v", got)
	}
	// Ailleurs que sous Incus, un nom faux s'efface sans perdre le reste.
	got := clipDeploy(&report.Deploy{Runtime: report.RuntimeDocker, ComposeProject: "app", Instance: "x y"})
	if got == nil || got.Instance != "" || got.ComposeProject != "app" {
		t.Errorf("docker : %+v", got)
	}
	// Le cluster d'une machine nœud (hôte sans moteur) passe, nettoyé comme le reste.
	if got := clipDeploy(&report.Deploy{Cluster: "prod\x1b" + strings.Repeat("x", 300)}); got == nil || len(got.Cluster) != 255 || strings.ContainsRune(got.Cluster, 0x1b) {
		t.Errorf("cluster : %+v", got)
	}
}
