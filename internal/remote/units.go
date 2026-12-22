package remote

// Unités des compteurs (v0.22, issue 51) : « 48 600 failles » ici et « 11 200 » là comptaient deux
// choses. Chaque réponse qui compte dit l'unité de ses nombres, par nom de champ ; les définitions
// sont dans docs/api.md, « Ce que comptent les nombres ».
const (
	unitFinding = "finding" // un constat : une faille, sur un paquet, sur une cible
	unitVuln    = "vuln"    // une faille unique, quel que soit le nombre de cibles
	unitAction  = "action"  // un geste
	unitTarget  = "target"  // une cible
	unitEvent   = "event"   // un constat apparu ou disparu, ou une décision

	keyUrgent = "urgent"
)

var summaryUnits = map[string]string{
	"counts": unitFinding, "relevant": unitFinding, "noise": unitFinding, "urgent_relevant": unitFinding, keyUrgent: unitFinding,
	"exploited": unitFinding, "dismissed": unitFinding, "new_24h": unitVuln, "new_7d": unitVuln,
}

var planUnits = map[string]string{
	keyUrgent: unitAction, "ready": unitAction, "decided": unitAction, "open": unitVuln, "fixable": unitVuln, "waiting": unitVuln,
	"waiting_exploited": unitVuln, "waiting_never": unitVuln, "waiting_followed": unitVuln,
}

var historyUnits = map[string]string{
	"open": unitFinding, keyUrgent: unitFinding, "opened_this_week": unitFinding, "new": unitEvent, "resolved": unitEvent, "fixed": unitEvent,
	"gone": unitEvent, "triaged": unitEvent, "known": unitFinding, "targets_added": unitTarget, "resolved_all_time": unitEvent,
}
