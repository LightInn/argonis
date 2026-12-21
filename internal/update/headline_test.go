package update

import (
	"strings"
	"testing"
)

// Ce qu'apporte une version : la première nouveauté, sans mise en forme, réduite à sa première
// proposition ; à défaut la première correction ; rien sans notes.
func TestHeadline(t *testing.T) {
	for notes, want := range map[string]string{
		"### Nouveautés\n\n- Une base ou un cache ouverts sur Internet alertent enfin, sans attendre une faille : `ARGONIS [10.0/10]` …\n\n### Corrections\n\n- Autre chose.": "Une base ou un cache ouverts sur Internet alertent enfin, sans attendre une faille",
		"### Nouveautés\n\n- Chart Helm : `rbac.pullSecrets` nomme les secrets de registre à lire (`espace/nom`) ; un Role par espace.":                                       "Chart Helm : rbac.pullSecrets nomme les secrets de registre à lire",
		"### Nouveautés\n\n- **Mises à jour automatiques de l'hôte :** le collecteur lit, sans rien exécuter, si la machine…":                                                 "Mises à jour automatiques de l'hôte",
		"### Corrections\n\n- [Réglages](x) : la page se recharge seule après un enregistrement réussi.":                                                                      "Réglages : la page se recharge seule après un enregistrement réussi",
		"": "",
	} {
		if got := Headline(notes); got != want {
			t.Errorf("Headline(%q) = %q, attendu %q", notes[:min(len(notes), 40)], got, want)
		}
	}
	long := Headline("- " + strings.Repeat("très long ", 30))
	if r := []rune(long); len(r) > headlineMax+1 || !strings.HasSuffix(long, "…") {
		t.Errorf("phrase longue : %q", long)
	}
}

// Les releases du serveur seulement : ni l'application desktop, ni une préversion.
func TestReleasesServerOnly(t *testing.T) {
	got := Releases([]Note{{Tag: "v0.16.0", Notes: "- A."}, {Tag: "desktop-v0.12.0"}, {Tag: "v0.17.0-rc.1"}, {Tag: "v0.15.0"}})
	if len(got) != 2 || got[0].Tag != "v0.16.0" || got[0].Headline != "A" || got[1].Tag != "v0.15.0" {
		t.Fatalf("%+v", got)
	}
}
