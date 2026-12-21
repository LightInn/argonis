package web

import "strings"

// intrusionSum : les signaux d'intrusion de l'aperçu en une seule ligne quand plusieurs
// machines en ont (sur un téléphone, une ligne par machine répétait la même phrase et le même
// lien).
type intrusionSum struct {
	Nodes         string // « principal et node1 », « a, b et c »
	Active, Grave int
}

// sumIntrusions : la somme des lignes d'intrusion (Nodes vide : une seule machine, sa ligne suffit).
func sumIntrusions(as []intrusionAlert) intrusionSum {
	var s intrusionSum
	if len(as) < 2 {
		return s
	}
	names := make([]string, len(as))
	for i, a := range as {
		names[i] = a.Node
		s.Active += a.Active
		s.Grave += a.Grave
	}
	last := len(names) - 1
	s.Nodes = strings.Join(names[:last], ", ") + " et " + names[last]
	return s
}
