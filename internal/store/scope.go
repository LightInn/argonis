package store

import (
	"context"
	"encoding/json"
	"slices"
)

// Le périmètre d'une lecture.
//
// Les lectures tirées de l'instantané (constats, plan, vue d'ensemble, cibles) suivent le
// dossier et l'étiquette du contexte (WithFolder, WithLabel) : l'instantané dérivé ne contient
// que leurs cibles. Les autres lisent leurs propres tables (suivi, journal, revérifications,
// machines, intrusions, analyses, fiches des failles) : elles prennent leur périmètre en
// argument, et l'appelant dit ce qu'il lit, toute la flotte (WholeFleet) ou celui de la requête
// (ScopeOf). Aucune ne l'oublie en silence : une lecture limitée à un dossier qui passerait
// par une route oubliée ne lirait que ce dossier.

// Scope : le périmètre d'une lecture hors de l'instantané.
type Scope struct {
	Folder, Label string // "" : pas de restriction de ce côté ; Folder peut valoir NoFolder
	// Limited : c'est la limite d'un accès (passkey ou appareil limités à un dossier), pas un
	// choix d'affichage. Ce qui regarde toute la flotte (machines, intrusions, analyses) n'y
	// est pas lu, et une faille absente du dossier n'y a pas de fiche.
	Limited bool
}

// WholeFleet : toute la flotte (collecteur, alertes, administrateur sans filtre).
var WholeFleet = Scope{}

// Whole dit si le périmètre couvre toute la flotte.
func (sc Scope) Whole() bool { return sc.Folder == "" && sc.Label == "" }

// ScopeOf : le périmètre de la requête, d'après son contexte.
func ScopeOf(ctx context.Context) Scope {
	return Scope{Folder: FolderScope(ctx), Label: LabelScope(ctx), Limited: AccessFolder(ctx) != ""}
}

type accessKey struct{}

// LimitTo restreint le contexte au dossier folder pour de bon : c'est la limite d'un accès
// (passkey de lecture ou appareil limités à un dossier). Un WithFolder posé ensuite (filtre
// d'une page, paramètre de l'API) ne l'élargit ni ne le déplace.
func LimitTo(ctx context.Context, folder string) context.Context {
	if folder == "" {
		return ctx
	}
	return context.WithValue(WithFolder(ctx, folder), accessKey{}, folder)
}

// AccessFolder : le dossier auquel l'accès de la requête est limité ("" : aucun).
func AccessFolder(ctx context.Context) string {
	f, _ := ctx.Value(accessKey{}).(string)
	return f
}

// targetsIn : les cibles du périmètre sc, présentes et retirées, rangées comme aujourd'hui
// (règles des dossiers et choix à la main), sous leur identifiant et sous celui que garde
// l'historique (StableName). nil quand sc couvre toute la flotte : pas de restriction.
func (s *Store) targetsIn(ctx context.Context, sc Scope) (map[string]bool, error) {
	if sc.Whole() {
		return nil, nil //nolint:nilnil // toute la flotte : rien à restreindre
	}
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	add := func(id string) { in[id], in[stableTargetID(id)] = true, true }
	for _, t := range sn.targets {
		if inScope(t.Folder, t.Labels, sc.Folder, sc.Label) {
			add(t.ID)
		}
	}
	gone, err := s.loadTargets(ctx, "t.present = 0")
	if err != nil || len(gone) == 0 {
		return in, err
	}
	qualifyProjects(gone)
	fl, err := s.loadFleet(ctx)
	if err != nil {
		return nil, err
	}
	settings, err := s.loadTargetSettings(ctx)
	if err != nil {
		return nil, err
	}
	for i := range gone {
		if folder, labels := fl.place(&gone[i].Target, settings[gone[i].ID]); inScope(folder, labels, sc.Folder, sc.Label) {
			add(gone[i].ID)
		}
	}
	return in, nil
}

// idList : les identifiants de in, en tableau JSON, pour une condition
// « IN (SELECT value FROM json_each(?)) ».
func idList(in map[string]bool) string {
	ids := make([]string, 0, len(in))
	for id := range in {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	b, _ := json.Marshal(ids)
	return string(b)
}

// vulnInScope dit si un accès limité au périmètre sc peut lire la fiche de la faille id : le
// dossier l'a (un constat), ou l'a eue (historique, décision de suivi). Tout autre périmètre
// lit toutes les fiches.
func (s *Store) vulnInScope(ctx context.Context, sc Scope, id string) (bool, error) {
	if !sc.Limited {
		return true, nil
	}
	sn, err := s.snapAll(ctx)
	if err != nil {
		return false, err
	}
	if len(sn.inFolder(sc.Folder, sc.Label).byVuln[id]) > 0 {
		return true, nil
	}
	in, err := s.targetsIn(ctx, sc)
	if err != nil || len(in) == 0 {
		return false, err
	}
	var n int
	err = s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM history_events WHERE vuln_id = ? AND target_id IN (SELECT value FROM json_each(?)))
		OR EXISTS (SELECT 1 FROM triage WHERE vuln_id = ? AND target_id IN (SELECT value FROM json_each(?)))`, id, idList(in), id, idList(in)).Scan(&n)
	return n > 0, err
}
