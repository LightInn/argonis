package link

import (
	"fmt"
	"strings"

	"github.com/LightInn/argonis/internal/intrusion"
	"github.com/LightInn/argonis/internal/report"
)

// Bornes d'un passage reçu d'un secondaire : il est rangé dans la base du principal et affiché.
const (
	maxIntrusionObs  = 50000
	maxIntrusionText = 1000
)

var (
	intrusionKinds      = map[string]bool{string(intrusion.KindRule): true, string(intrusion.KindState): true}
	intrusionSeverities = map[string]bool{"critique": true, "haute": true, "moyenne": true, "basse": true}
)

// checkIntrusion refuse un passage qui ne vient pas des contrôles connus du principal, et
// borne ses textes. Un secondaire compromis peut mentir sur sa machine ; il ne doit pas pouvoir
// remplir la base ni y glisser des contrôles qui n'existent pas.
func checkIntrusion(rep *report.Intrusion) error {
	known := map[string]bool{}
	for _, c := range intrusion.Stage1() {
		known[c.ID] = true
	}
	if len(rep.Observations) > maxIntrusionObs {
		return fmt.Errorf("%d observations : au plus %d", len(rep.Observations), maxIntrusionObs)
	}
	for _, ids := range []map[string]bool{rep.Ran, scopeIDs(rep.Scopes)} {
		for id := range ids {
			if !known[id] {
				return fmt.Errorf("contrôle inconnu : %q", clip(id))
			}
		}
	}
	for i := range rep.Observations {
		if err := checkObs(&rep.Observations[i], rep.Ran); err != nil {
			return err
		}
	}
	boundReasons(rep.Unreadable, known)
	boundReasons(rep.Unavailable, known)
	return nil
}

func scopeIDs(m map[string]int) map[string]bool {
	out := make(map[string]bool, len(m))
	for id := range m {
		out[id] = true
	}
	return out
}

// checkObs refuse une observation d'un contrôle non terminé ou d'une forme inconnue, et borne
// ses textes.
func checkObs(o *report.IntrusionObs, ran map[string]bool) error {
	if _, ok := ran[o.Check]; !ok {
		return fmt.Errorf("observation d'un contrôle non terminé : %q", clip(o.Check))
	}
	if !intrusionKinds[o.Kind] || !intrusionSeverities[o.Severity] || o.Key == "" {
		return fmt.Errorf("observation invalide (%q, %q)", clip(o.Kind), clip(o.Severity))
	}
	for _, f := range []*string{&o.Key, &o.Title, &o.Detail, &o.Fingerprint, &o.Path, &o.Reason, &o.Package} {
		*f = bound(*f)
	}
	return nil
}

// boundReasons garde les motifs des seuls contrôles connus, bornés.
func boundReasons(m map[string]string, known map[string]bool) {
	for k, v := range m {
		if !known[k] {
			delete(m, k)
			continue
		}
		m[k] = bound(v)
	}
}

// bound coupe un texte trop long, sans couper un caractère.
func bound(s string) string {
	if len(s) <= maxIntrusionText {
		return s
	}
	return strings.ToValidUTF8(s[:maxIntrusionText], "") + "…"
}
