package relevance

import (
	"regexp"
	"strings"
)

// Les commandes d'un conteneur et d'une image servent à la pertinence (StartCommand,
// explicitInstall) et peuvent porter un mot de passe ou un jeton. Comme pour les étiquettes, une
// valeur qui n'a pas à quitter la machine est retirée avant l'envoi : le nom de l'option ou de la
// variable reste, sa valeur devient ***. Le masque se fie aux noms : il ne voit pas une option
// courte (« -a valeur ») ni une variable au nom qui ne dit rien.
const (
	masked = "***"
	// sensitive : le nom d'une option ou d'une variable dont la valeur est un secret. key, pass
	// et _auth ne comptent sinon qu'à la fin du nom : AUTH_MODE ou KEYCLOAK_VERSION ne cachent rien.
	sensitive = `(?:[\w.-]*(?:passw(?:or)?d|passphrase|secret|token|credential|masterauth|basic[-_.]?auth|(?:api|private|access)[-_.]?key)[\w.-]*|[\w.-]*(?:pass|pwd|keys?|_auth))`
	// quoted : une valeur entre guillemets, jusqu'à la fin s'il en manque un (texte coupé).
	quoted = `"[^"]*(?:"|$)|'[^']*(?:'|$)`
	// maxLayerCmd borne la commande d'une couche.
	maxLayerCmd = 400
)

var (
	// Dans une ligne de shell : « NOM=valeur » et « --option valeur ». Une valeur qui commence
	// par $ est lue ailleurs ($JETON, $(cat fichier)) : ce n'est pas un secret.
	textAssign = regexp.MustCompile(`(?i)(` + sensitive + `=)(?:` + quoted + `|[^\s"';&|$][^\s"';&|]*)`)
	textOption = regexp.MustCompile(`(?i)((?:^|[\s"'])--?` + sensitive + `\s+)(?:` + quoted + `|[^\s"';&|$-][^\s"';&|]*)`)
	// Les identifiants d'une adresse : « https://nom:motdepasse@hôte », « https://jeton@hôte ».
	urlUser = regexp.MustCompile(`://[^\s/"']+@`)

	// Dans une liste d'arguments, la valeur va jusqu'au bout de l'argument.
	argAssign = regexp.MustCompile(`(?i)^-{0,2}` + sensitive + `=`)
	argOption = regexp.MustCompile(`(?i)^--?` + sensitive + `$`)

	// Docker écrit les ARG et leurs valeurs, sans guillemets, devant la commande de la couche :
	// « RUN |2 JETON=abc VERSION=1 /bin/sh -c apt-get install -y perl ».
	buildArgs  = regexp.MustCompile(`^(?:RUN )?\|\d+ `)
	layerShell = regexp.MustCompile(` /\S*sh `)
	// installCmd attend un texte en minuscules (explicitInstall) ; ici la casse reste (« pacman -S »).
	layerInstall = regexp.MustCompile(`(?i)` + installCmd.String())
)

// MaskText masque les secrets d'une ligne de shell (script de package.json, « sh -c »).
func MaskText(s string) string {
	s = urlUser.ReplaceAllString(s, "://"+masked+"@")
	s = textAssign.ReplaceAllString(s, "${1}"+masked)
	return textOption.ReplaceAllString(s, "${1}"+masked)
}

// MaskArgs masque les secrets d'une commande découpée en arguments, sans changer leur nombre ni
// leur ordre. nil reste nil : le conteneur lance alors la commande de son image (StartCommand).
func MaskArgs(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	value := false
	for i, a := range args {
		switch {
		case value && !strings.HasPrefix(a, "--"):
			out[i] = masked
		case argAssign.MatchString(a) && (strings.HasPrefix(a, "-") || !strings.ContainsAny(a, " \t\n")):
			name, _, _ := strings.Cut(a, "=")
			out[i] = name + "=" + masked
		default:
			out[i] = MaskText(a)
		}
		value = argOption.MatchString(a)
	}
	return out
}

// LayerCommand : ce qui sert de la commande d'une couche d'image (explicitInstall) : vide si elle
// n'installe aucun paquet système, sinon sans les ARG écrits devant et sans secret.
func LayerCommand(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if buildArgs.MatchString(s) {
		if i := layerShell.FindStringIndex(s); i != nil {
			s = s[i[0]+1:]
		} else if i := layerInstall.FindStringIndex(s); i != nil {
			s = s[i[0]:]
		}
	}
	if !layerInstall.MatchString(s) {
		return ""
	}
	s = MaskText(s)
	if len(s) > maxLayerCmd {
		return s[:maxLayerCmd]
	}
	return s
}
