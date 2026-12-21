package store

import (
	"regexp"
	"strings"
)

// Cycle de vie d'une faille sur une cible, de l'annonce à la vérification :
//
//	annoncée → exposé → corrigé en amont → installable → déployé → vérifié
//
// « annoncée » concerne les pré-annonces (veille, pas encore de paquet touché connu) ;
// « déployé » et « vérifié » les constats disparus (voir Resolved).
const (
	StageAnnounced = "announced" // avis publié, versions touchées pas encore connues
	StageExposed   = "exposed"   // installé et vulnérable, aucun correctif publié
	StageUpstream  = "upstream"  // correctif publié, mais à attendre de l'éditeur de l'image
	StageAvailable = "available" // correctif installable par vous
	StageDeployed  = "deployed"  // le constat a disparu de l'inventaire
	StageVerified  = "verified"  // toujours absent après un nouvel inventaire complet
)

// Stages liste les étapes dans l'ordre.
var Stages = []string{StageAnnounced, StageExposed, StageUpstream, StageAvailable, StageDeployed, StageVerified}

// StageLabel donne le libellé d'une étape.
func StageLabel(s string) string {
	switch s {
	case StageAnnounced:
		return "annoncée"
	case StageExposed:
		return "exposé"
	case StageUpstream:
		return "corrigé en amont"
	case StageAvailable:
		return "installable"
	case StageDeployed:
		return "déployé"
	case StageVerified:
		return "vérifié"
	}
	return s
}

// Stage renvoie l'étape d'un constat présent dans l'inventaire.
func (f Finding) Stage() string {
	switch {
	case f.Fixed == "":
		return StageExposed
	case f.Kind == KindContainer && f.Origin == OriginUsed:
		// Image utilisée telle quelle : le correctif existe, mais c'est à l'éditeur de
		// l'image de le livrer (ou à vous de reconstruire par-dessus).
		return StageUpstream
	}
	return StageAvailable
}

// StageLabel renvoie le libellé de l'étape du constat. Sans correctif, sur un système que la
// sécurité ne suit plus, il n'y a rien à attendre : « jamais ».
func (f Finding) StageLabel() string {
	if f.Fixed == "" && f.OSEnd.Never() {
		return labelNever
	}
	return StageLabel(f.Stage())
}

// labelNever : l'étape d'une faille sans correctif sur un système en fin de support.
const labelNever = "jamais : système en fin de support"

// Options de remédiation, dans l'ordre de l'interface.
const (
	FixUpdate     = "update"       // mettre à jour
	FixWorkaround = "workaround"   // contourner
	FixReduce     = "reduce"       // réduire l'exposition
	FixCut        = "cut"          // couper le service
	FixPostpone   = "postpone"     // reporter
	FixNotAffect  = "not_affected" // non concerné
)

// Remedy est une option de remédiation d'un constat.
type Remedy struct {
	Kind        string `json:"kind"`
	Label       string `json:"label"`
	Detail      string `json:"detail"`
	Possible    bool   `json:"possible"`    // applicable en l'état
	Recommended bool   `json:"recommended"` // option conseillée (une seule au plus)
	Status      string `json:"status"`      // statut de suivi à enregistrer si on la retient ("" : aucun)
}

var workaroundRe = regexp.MustCompile(`(?is)(?:^|\n)[#*\s]*(?:workarounds?|mitigations?|mitigating factors)[*:\s]*\n?(.{10,600}?)(?:\n\s*\n|\n#|$)`)

// Workaround extrait le contournement décrit dans une fiche de faille, s'il y en a un.
func Workaround(details string) string {
	m := workaroundRe.FindStringSubmatch(details)
	if m == nil {
		return ""
	}
	w := strings.Join(strings.Fields(m[1]), " ")
	if l := strings.ToLower(w); strings.HasPrefix(l, "there are no") || strings.HasPrefix(l, "no known") || strings.HasPrefix(l, "none") || strings.HasPrefix(l, "n/a") {
		return ""
	}
	if len(w) > 400 {
		w = w[:400] + "…"
	}
	return w
}

// Remedies propose les options de remédiation d'un constat, d'après le correctif connu,
// le contournement décrit dans la fiche (details), l'exposition, l'origine de la cible et
// sa topologie déclarée. La plus adaptée est marquée Recommended.
func (f Finding) Remedies(details string) []Remedy {
	urgent := f.KEV || f.Priority >= 70
	up, wa, red, cut := f.updateRemedy(), workaroundRemedy(details), f.reduceRemedy(), f.cutRemedy()
	out := []Remedy{up, wa, red, cut, {
		Kind: FixPostpone, Label: "Reporter", Possible: !urgent, Status: StatusPostponed,
		Detail: map[bool]string{true: "Déconseillé : faille exploitée ou priorité élevée.", false: "Revoir la faille plus tard (7, 30 ou 90 jours) ; elle quitte la liste jusque-là."}[urgent],
	}, f.notAffectedRemedy()}
	pick := f.pickRemedy(urgent, up.Possible, wa.Possible, red.Possible, cut.Possible)
	for i := range out {
		out[i].Recommended = out[i].Kind == pick
	}
	return out
}

func (f Finding) updateRemedy() Remedy {
	up := Remedy{Kind: FixUpdate, Label: "Mettre à jour", Status: StatusInProgress}
	switch f.Stage() {
	case StageAvailable:
		up.Possible = true
		up.Detail = "Passer " + f.Package + " de " + f.Version + " à " + f.Fixed + " ou plus, puis redéployer."
		if f.Ecosystem != "" && f.Kind == KindContainer {
			up.Detail += " Le paquet vient de l'image : reconstruire l'image avec une base à jour suffit souvent."
		}
	case StageUpstream:
		up.Possible = true
		up.Detail = "Correctif publié (" + f.Package + " " + f.Fixed + ") : prendre la dernière version de l'image, ou attendre que l'éditeur la publie."
	default:
		up.Detail = "Aucune version corrigée n'est publiée pour " + f.Package + " : surveiller l'avis."
		if f.OSEnd.Never() {
			up.Detail = osEndedSentence(f.OSEnd) + " : aucun correctif ne viendra pour " + f.Package + "." + migrateTo(f.OSEnd)
		}
	}
	return up
}

func workaroundRemedy(details string) Remedy {
	wa := Remedy{Kind: FixWorkaround, Label: "Contourner", Status: StatusInProgress}
	if w := Workaround(details); w != "" {
		wa.Possible, wa.Detail = true, "Contournement indiqué par l'avis : "+w
	} else {
		wa.Detail = "L'avis ne décrit pas de contournement : désactiver la fonction touchée si elle n'est pas utilisée."
	}
	return wa
}

func (f Finding) reduceRemedy() Remedy {
	red := Remedy{Kind: FixReduce, Label: "Réduire l'exposition", Status: StatusInProgress}
	switch {
	case f.Exposed && f.Role == RoleProxy:
		red.Possible = true
		red.Detail = "La cible est le point d'entrée : filtrer en amont (pare-feu, WAF, liste d'adresses) ou limiter les routes publiées."
	case f.Exposed && f.ExposureUnsure:
		red.Possible = true
		red.Detail = "La cible peut être joignable de l'extérieur (port publié, aucune adresse publique lue) : vérifier d'Internet si le port répond ; s'il répond, retirer le port public, la placer derrière le proxy avec authentification ou la réserver au VPN."
	case f.Exposed:
		red.Possible = true
		red.Detail = "La cible est joignable de l'extérieur : retirer le port public, la placer derrière le proxy avec authentification ou la réserver au VPN."
	default:
		red.Detail = "La cible n'est pas exposée à Internet : l'exposition est déjà réduite."
	}
	return red
}

func (f Finding) cutRemedy() Remedy {
	cut := Remedy{Kind: FixCut, Label: "Couper", Status: StatusInProgress}
	switch f.Outage {
	case OutageAny, OutageHours:
		cut.Possible = true
		cut.Detail = "Arrêter la cible jusqu'au correctif : la coupure déclarée tolérable (" + OutageLabel(f.Outage) + ") le permet."
	case OutageMinutes:
		cut.Detail = "Seule une coupure de quelques minutes est tolérée : un arrêt n'est envisageable que pour redéployer."
	case OutageNone:
		cut.Detail = "Aucune coupure tolérée sur cette cible : ne pas l'arrêter."
	default:
		cut.Possible = f.Role != RoleProxy && f.Role != RoleDatabase && f.Role != RoleInfra
		cut.Detail = "Coupure tolérée non déclarée (page de la cible) : à évaluer."
		if f.Role == RoleDatabase || f.Role == RoleProxy {
			cut.Detail += " Couper un(e) " + RoleLabel(f.Role) + " arrête les applications qui en dépendent."
		}
	}
	return cut
}

func (f Finding) notAffectedRemedy() Remedy {
	na := Remedy{
		Kind: FixNotAffect, Label: "Non concerné", Status: StatusFalsePositive,
		Detail: "Le code vulnérable n'est pas utilisé ici : le noter avec sa justification.",
	}
	if f.Noisy() {
		na.Possible = true
		na.Detail = "Probablement non concerné : " + firstReason(f) + " À confirmer, puis le noter."
	} else {
		na.Detail += " Rien ne l'indique pour l'instant."
	}
	return na
}

// pickRemedy : corriger si on peut, sinon réduire ou contourner en attendant ; écarter le bruit.
func (f Finding) pickRemedy(urgent, update, workaround, reduce, cut bool) string {
	switch {
	case f.Noisy():
		return FixNotAffect
	case update && (f.Stage() == StageAvailable || !f.Exposed):
		return FixUpdate
	case reduce && urgent:
		return FixReduce
	case workaround:
		return FixWorkaround
	case update:
		return FixUpdate
	case reduce:
		return FixReduce
	case urgent && cut:
		return FixCut
	case urgent:
		return FixWorkaround
	}
	return FixPostpone
}

func firstReason(f Finding) string {
	if len(f.Reasons) == 0 {
		return ""
	}
	t := f.Reasons[0].Text
	if !strings.HasSuffix(t, ".") {
		t += "."
	}
	return t
}
