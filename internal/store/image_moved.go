package store

import (
	"slices"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/report"
)

// Le tag d'une image déplacé sous un conteneur.
//
// Quand une image plus récente est téléchargée sous le tag d'un conteneur (un autre service l'a
// tirée, ou un « docker pull » sans recréation), le conteneur continue de tourner sur l'ancienne
// et Docker ne liste plus que l'identifiant de celle-ci (« sha256:… »). Le collecteur reprend alors
// la référence du lancement et note que le tag désigne une autre image locale (Target.TagMoved) :
// le geste n'est pas de retélécharger, l'image à jour est là, mais de recréer les conteneurs.

// isImageID : la référence n'est que l'identifiant d'une image, sans nom ni tag.
func isImageID(ref string) bool { return strings.HasPrefix(ref, "sha256:") }

// imageKey : l'image d'une clé de geste. Un identifiant (sha256:…) est gardé entier : NormImage
// n'en garderait que « sha256 », et deux images différentes feraient un seul geste.
func imageKey(ref string) string {
	if isImageID(ref) {
		return strings.ToLower(strings.TrimSpace(ref))
	}
	return NormImage(ref)
}

// countMoved compte une cible d'un geste d'image : tag déplacé ou non.
func (x *actAcc) countMoved(f *Finding) {
	if !f.TagMoved {
		x.stayed++
		return
	}
	x.moved++
	if f.Role == RoleDatabase {
		x.movedDB++
	}
}

// pulledImages : un geste d'image dont tous les conteneurs ont leur image à jour déjà sur la
// machine devient « Redémarrer » : la version à monter et la vérification du registre ne
// changent rien à ce qu'il y a à faire, et le geste n'est jamais dit à jour.
func pulledImages(acc map[string]*actAcc) {
	for _, x := range acc {
		a := &x.a
		if a.Kind != ActImage || x.moved == 0 || x.stayed > 0 || a.LocalBuild {
			continue
		}
		a.Pulled, a.OnLatest, a.VersionCheck = true, false, CheckNewer
		a.To, a.SeriesChange = "", false
		a.Title = pulledTitle(len(a.Targets), x.movedDB == x.moved, a.Targets)
	}
}

// pulledTitle : « Redémarrer db-1 : … », « Redémarrer ces 12 bases : … ».
func pulledTitle(n int, databases bool, targets []ActionTarget) string {
	const why = " : l'image à jour est déjà sur la machine"
	if n == 1 {
		return "Redémarrer " + targets[0].Name + why
	}
	what := " conteneurs"
	if databases {
		what = " bases"
	}
	return "Redémarrer ces " + strconv.Itoa(n) + what + why
}

// pulledSteps : recréer les conteneurs sur l'image déjà téléchargée.
func pulledSteps(a *Action, d *report.Deploy) ([]string, string) {
	cmd := ""
	ref := a.Image + ":" + orLatest(a.From)
	steps := []string{"Le tag " + ref + " désigne déjà une image plus récente, téléchargée sur la machine, mais ces conteneurs tournent encore sur l'ancienne : les recréer suffit, sans rien retélécharger."}
	switch d.Manager {
	case report.ManagerCoolify:
		steps = append(steps, "Dans Coolify : « Restart » de chaque ressource, qui recrée son conteneur sur l'image déjà là.")
	case report.ManagerCompose:
		step := "Recréer le service avec " + composeBin(d) + " (un simple « docker restart » garderait l'ancienne image)."
		if len(a.Targets) == 1 && d.Service != "" {
			cmd = composeBin(d) + " up -d " + shellRef(d.Service)
			if d.ComposeDir != "" {
				cmd = "cd " + shellRef(d.ComposeDir) + " && " + cmd
			}
			step += composeV1Hint(d, cmd)
		}
		steps = append(steps, step)
	default:
		steps = append(steps, "Recréer chaque conteneur avec la même configuration (docker compose up -d, ou l'outil qui l'a lancé) : un simple « docker restart » garderait l'ancienne image.")
	}
	return steps, cmd
}

// unnamedImage : conteneur lancé par l'identifiant de son image (ou dont la référence n'a pas pu
// être relue) : sans nom ni tag, rien ne dit quelle version la remplace. Le geste ne prend jamais
// un condensat pour titre.
func (a *Action) unnamedImage(f *Finding) {
	a.Title = "Identifier l'image " + de(displayTarget(f))
	a.Image, a.From, a.To = "", "", ""
	a.VersionCheck = CheckUnknown
	a.unnamed = true
}

// unnamedTitles : le geste d'une image sans nom qui tourne dans plusieurs conteneurs les nomme
// (« Identifier l'image d'app-003 et app-004 ») ; jamais le condensat.
func unnamedTitles(acc map[string]*actAcc) {
	for _, x := range acc {
		a := &x.a
		if !a.unnamed || len(a.Targets) < 2 {
			continue
		}
		names := make([]string, 0, len(a.Targets))
		for _, t := range a.Targets {
			names = append(names, t.Name)
		}
		slices.Sort(names)
		names = slices.Compact(names)
		a.Title = "Identifier l'image " + de(listNames(names))
	}
}

// listNames : « a », « a et b », « a, b et c », « a, b et 3 autres ».
func listNames(names []string) string {
	switch n := len(names); {
	case n == 1:
		return names[0]
	case n <= 3:
		return strings.Join(names[:n-1], ", ") + " et " + names[n-1]
	default:
		return strings.Join(names[:2], ", ") + " et " + strconv.Itoa(n-2) + " autres"
	}
}

// unnamedSteps : retrouver d'où viennent les conteneurs pour les recréer depuis une référence
// nommée (n : leur nombre, tous sur la même image).
func unnamedSteps(n int) ([]string, string) {
	who, from := "Ce conteneur tourne", "d'où il est lancé (Coolify, fichier compose, docker run) et le recréer"
	if n > 1 {
		who, from = "Ces "+strconv.Itoa(n)+" conteneurs tournent", "d'où chacun est lancé (Coolify, fichier compose, docker run) et les recréer"
	}
	return []string{
		who + " sur une image désignée par son seul identifiant (sha256:…) : ni son nom ni son tag ne sont connus, Argonis ne peut pas dire quelle version la remplace.",
		"Retrouver " + from + " depuis une référence nommée et à jour (nom:tag).",
	}, ""
}
