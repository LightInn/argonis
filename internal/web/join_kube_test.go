package web

import (
	"strings"
	"testing"
)

// Principal dans un pod (chart) : le jeton se donne d'abord au chart d'un autre cluster, en mode
// secondaire, par helm ; l'installation sur une machine reste proposée en second. Sans adresse
// réglée, join.url est à compléter. Réception fermée : le chart l'ouvre, pas sudo argonis setup.
func TestJoinTokenInKubernetes(t *testing.T) {
	srv, err := New(seed(t), "", "0.9.0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Join = JoinInfo{Enabled: true, Pin: strings.Repeat("ab", 32), URL: "https://ADRESSE-DU-PRINCIPAL:8485", Kube: true}
	h := srv.Handler()
	code, b, _ := get(t, h, "POST", "/nodes/token", map[string]string{"HX-Request": "true"})
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	for _, w := range []string{
		"helm install argonis oci://ghcr.io/lightinn/charts/argonis -n argonis --create-namespace",
		"--set mode=secondaire --set clusterName=&lt;nom du cluster&gt;",
		"--set join.token=argonis1.",
		"--set join.url=https://&lt;adresse du principal&gt;:8485",
		"secondaries.publicURL",
		"Une machine hors de ce cluster",
		"sh -s -- secondaire --token argonis1.",
	} {
		if !strings.Contains(b, w) {
			t.Errorf("jeton dans un pod sans %q :\n%s", w, b)
		}
	}
	if strings.Contains(b, "sudo argonis setup") {
		t.Errorf("sudo argonis setup dans un pod :\n%s", b)
	}

	// Adresse réglée : elle est dans le jeton, pas de join.url.
	srv.Join.URL = "https://argonis.exemple.org:31415"
	_, b, _ = get(t, h, "POST", "/nodes/token", map[string]string{"HX-Request": "true"})
	if strings.Contains(b, "join.url") || strings.Contains(b, "secondaries.publicURL") {
		t.Errorf("adresse réglée :\n%s", b)
	}

	// Hors d'un pod : rien ne change.
	srv.Join.Kube = false
	_, b, _ = get(t, h, "POST", "/nodes/token", map[string]string{"HX-Request": "true"})
	if strings.Contains(b, "helm install") || !strings.Contains(b, "choisissez <b>Secondaire</b>") {
		t.Errorf("hors d'un pod :\n%s", b)
	}

	// Réception fermée dans un pod : la valeur du chart, pas l'assistant.
	srv.Join = JoinInfo{Kube: true}
	srv.Place = podPlace
	_, b, _ = get(t, h, "GET", "/parametres?tab=machines", nil)
	if !strings.Contains(b, "--set secondaries.enabled=true") || strings.Contains(b, "relancez <code>sudo argonis setup</code>") {
		t.Errorf("réception fermée dans un pod : %v", strings.Contains(b, "secondaries.enabled"))
	}
}
