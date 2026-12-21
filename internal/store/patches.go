package store

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"time"
)

// Clés de meta de la veille des correctifs (voir notify.Patches).
const (
	MetaPatchWaiting = "patch_waiting" // JSON : constats pertinents sans correctif au dernier passage
	MetaPatchBumps   = "patch_bumps"   // JSON : mises à jour de version déjà vues
	MetaPatchLog     = "patch_log"     // JSON : correctifs devenus disponibles, 7 derniers jours
)

// PatchKeep est la durée pendant laquelle un correctif devenu disponible reste listé.
const PatchKeep = 7 * 24 * time.Hour

// PatchEvent est un correctif devenu disponible : des failles qui passent de « sans
// correctif » à corrigeables, ou une nouvelle version publiée d'une image ou d'un chart.
type PatchEvent struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`             // vuln ou version
	Subject string    `json:"subject"`          // cible, ou composant
	Summary string    `json:"summary"`          // ce qui change, en une phrase
	IDs     []string  `json:"ids,omitempty"`    // failles concernées
	Urgent  bool      `json:"urgent,omitempty"` // exploitée (KEV) ou priorité urgente
}

// PatchSet lit un ensemble de clés mémorisé. known vaut false avant le tout premier
// passage : l'appelant amorce alors sans rien signaler.
func (s *Store) PatchSet(ctx context.Context, key string) (set map[string]bool, known bool, err error) {
	raw, err := s.Meta(ctx, key)
	if err != nil || raw == "" {
		return nil, false, err
	}
	var l []string
	if !readableJSON(raw, &l) {
		return nil, false, nil // état illisible : on repart d'un amorçage silencieux
	}
	set = make(map[string]bool, len(l))
	for _, k := range l {
		set[k] = true
	}
	return set, true, nil
}

// SetPatchSet mémorise un ensemble de clés (trié : JSON stable).
func (s *Store) SetPatchSet(ctx context.Context, key string, set map[string]bool) error {
	l := make([]string, 0, len(set))
	for k := range set {
		l = append(l, k)
	}
	sort.Strings(l)
	b, _ := json.Marshal(l) // []string : aucune erreur possible
	return s.SetMeta(ctx, key, string(b))
}

// PatchLog liste les correctifs devenus disponibles depuis since, les plus récents d'abord ;
// rien pour un accès limité à un dossier.
func (s *Store) PatchLog(ctx context.Context, sc Scope, since time.Time) ([]PatchEvent, error) {
	if sc.Limited { // le journal des correctifs nomme les projets de toute la flotte
		return nil, nil
	}
	raw, err := s.Meta(ctx, MetaPatchLog)
	if err != nil || raw == "" {
		return nil, err
	}
	var all []PatchEvent
	if !readableJSON(raw, &all) {
		return nil, nil // journal illisible : vide
	}
	var out []PatchEvent
	for _, e := range all {
		if !e.At.Before(since) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out, nil
}

// AppendPatchLog ajoute des correctifs au journal et oublie ceux de plus de PatchKeep.
func (s *Store) AppendPatchLog(ctx context.Context, now time.Time, events []PatchEvent) error {
	old, err := s.PatchLog(ctx, WholeFleet, now.Add(-PatchKeep))
	if err != nil {
		return err
	}
	all := slices.Concat(events, old)
	if len(all) > 300 {
		all = all[:300]
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, MetaPatchLog, string(b))
}

// readableJSON décode un état enregistré ; false s'il est illisible (écrit par une autre version).
func readableJSON(raw string, v any) bool { return json.Unmarshal([]byte(raw), v) == nil }
