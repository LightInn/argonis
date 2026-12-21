package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/report"
)

// Dossiers et étiquettes : ranger une flotte de projets (personnels, clients, travail).
//
// Chaque cible a au plus un dossier et des étiquettes libres. Ils viennent de règles à
// motifs (réglages fleet.folders et fleet.labels, publiés par le collecteur dans fleet_rules)
// et d'un choix à la main par cible (target_settings), qui l'emporte pour le dossier et
// s'ajoute pour les étiquettes. Sans règle ni choix, aucune cible n'a de dossier et rien ne
// change à l'écran.
//
// Un dossier sert de filtre global : WithFolder restreint toutes les lectures d'un contexte
// (vue d'ensemble, constats, plan d'action) aux cibles du dossier, sur un instantané dérivé
// calculé une fois par dossier.

const fleetSchema = `
CREATE TABLE IF NOT EXISTS fleet_rules (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	folders TEXT NOT NULL DEFAULT '',
	labels TEXT NOT NULL DEFAULT ''
);
`

// NoFolder désigne, dans un filtre, les cibles rangées dans aucun dossier.
const NoFolder = "-"

// FleetRule range dans un dossier (ou marque d'une étiquette) les cibles qui satisfont l'un
// de ses motifs. Écrite « nom=motif,motif » ; un motif est « champ:glob » (project, node,
// namespace, cluster, image, name) ou un glob seul, comparé à l'identifiant, au nom, au nom
// Coolify et à la machine (comme connectors.repo_map). « * » vaut n'importe quoi ; la casse
// est ignorée.
type FleetRule struct {
	Name     string
	Patterns []FleetPattern
}

// FleetPattern : un motif d'une règle.
type FleetPattern struct{ Field, Glob string }

// Champs d'un motif.
const (
	fieldProject   = "project"
	fieldNode      = "node"
	fieldNamespace = "namespace"
	fieldCluster   = "cluster"
	fieldImage     = "image"
	fieldName      = "name"
)

var fleetFields = []string{fieldProject, fieldNode, fieldNamespace, fieldCluster, fieldImage, fieldName}

// ParseFleetRules lit une règle par ligne (ou séparées par « ; ») ; les commentaires et les
// lignes mal formées sont ignorés (les réglages les refusent à la saisie, voir CheckFleetRule).
func ParseFleetRules(s string) []FleetRule {
	var out []FleetRule
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ';' }) {
		if r, err := parseFleetRule(l); err == nil && r.Name != "" {
			out = append(out, r)
		}
	}
	return out
}

// CheckFleetRule vérifie une ligne de règle (vide ou commentaire : acceptée).
func CheckFleetRule(l string) error {
	r, err := parseFleetRule(l)
	if err != nil || len(r.Patterns) == 0 {
		return err
	}
	_, pats, _ := strings.Cut(l, "=")
	for p := range strings.SplitSeq(pats, ",") {
		if err := checkPatternPrefix(p); err != nil {
			return err
		}
	}
	return nil
}

func parseFleetRule(l string) (FleetRule, error) {
	l = strings.TrimSpace(l)
	if l == "" || strings.HasPrefix(l, "#") {
		return FleetRule{}, nil
	}
	name, pats, ok := strings.Cut(l, "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" || strings.TrimSpace(pats) == "" {
		return FleetRule{}, errors.New("attendu nom=motif,motif, par exemple client-a=project:shop*,node:db1*")
	}
	r := FleetRule{Name: name}
	for p := range strings.SplitSeq(pats, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		field, glob, typed := strings.Cut(p, ":")
		if typed && slices.Contains(fleetFields, strings.ToLower(field)) {
			r.Patterns = append(r.Patterns, FleetPattern{Field: strings.ToLower(field), Glob: strings.ToLower(strings.TrimSpace(glob))})
			continue
		}
		r.Patterns = append(r.Patterns, FleetPattern{Glob: strings.ToLower(p)})
	}
	if len(r.Patterns) == 0 {
		return FleetRule{}, errors.New("règle sans motif : " + l)
	}
	return r, nil
}

// matches : la cible satisfait l'un des motifs.
func (r FleetRule) matches(t *Target) bool {
	return slices.ContainsFunc(r.Patterns, func(p FleetPattern) bool { return p.matches(t) })
}

func (p FleetPattern) matches(t *Target) bool {
	var vals []string
	switch p.Field {
	case fieldProject:
		vals = []string{t.Project, t.CoolifyProject}
	case fieldNode:
		vals = []string{t.Node}
	case fieldNamespace:
		if t.Deploy != nil {
			vals = []string{t.Deploy.Namespace}
		}
	case fieldCluster:
		// Le cluster Kubernetes d'un pod (voir ClusterOf) ; inconnu, la machine qui le porte. Une
		// machine nœud d'un cluster (NodeCluster) en fait partie aussi : ses paquets et son k3s.
		if c := ClusterOf(t.Deploy); c != "" {
			vals = []string{c}
		} else if t.Deploy != nil && t.Deploy.Runtime == report.RuntimeKube {
			vals = []string{t.Node}
		} else if c := NodeCluster(t.Kind, t.Deploy); c != "" {
			vals = []string{c}
		}
	case fieldImage:
		name, _ := imageName(t.Image)
		vals = []string{t.Image, name}
	case fieldName:
		vals = []string{t.Name, t.CoolifyName, StableName(t.Name)}
	default:
		vals = []string{t.ID, t.Name, t.CoolifyName, t.Node}
	}
	return slices.ContainsFunc(vals, func(v string) bool { return v != "" && wildMatch(p.Glob, strings.ToLower(v)) })
}

// RulePreview : ce qu'une règle fait aujourd'hui, à sa place dans la liste.
type RulePreview struct {
	Designated int             // cibles que ses motifs désignent
	Placed     int             // cibles qu'elle range (dossier) ou marque (étiquette)
	Names      []string        // les premières rangées, nommées comme sur Projets
	Elsewhere  []RuleElsewhere // désignées mais rangées ailleurs (dossiers seulement)
	Fields     []string        // champs de ses motifs, dans l'ordre ("" : sans champ)
	Unknown    []string        // préfixes « x: » qui ne sont pas des champs (le motif est pris tel quel)
	Dead       []DeadPattern   // motifs qui ne désignent aucune cible présente
}

// DeadPattern : un motif qui ne désigne rien, et le motif voisin qui désignerait des cibles
// (Suggest, "" : aucun), par exemple « facturation » pour « project:facturation ».
type DeadPattern struct {
	Pattern, Suggest string
	Suggested        int // cibles que désignerait Suggest
}

// RuleElsewhere : des cibles qu'une règle désigne mais qu'une règle plus haute, ou un choix à
// la main, range dans un autre dossier.
type RuleElsewhere struct {
	Folder string
	ByHand bool
	N      int
}

// PreviewRule : ce que fait la règle i de la liste lines (règles de dossier, ou d'étiquette avec
// labels), comme le rangement l'appliquerait : un dossier prend une cible que ni un choix à la
// main ni une règle plus haute n'a rangée ailleurs ; une étiquette marque tout ce qu'elle désigne.
// Les cibles sont nommées comme sur Projets (application Coolify, sinon nom) avec leur machine,
// shown au plus. Une règle mal formée ne désigne rien (la saisie les refuse, voir CheckFleetRule).
func (s *Store) PreviewRule(ctx context.Context, lines []string, i int, labels bool, shown int) (RulePreview, error) {
	var p RulePreview
	if i < 0 || i >= len(lines) {
		return p, nil
	}
	r, _ := parseFleetRule(lines[i]) // mal formée : vide
	if r.Name == "" {
		return p, nil
	}
	p.Fields, p.Unknown = patternFields(r)
	var above []FleetRule
	if !labels {
		above = ParseFleetRules(strings.Join(lines[:i], "\n"))
	}
	sn, err := s.snapAll(ctx)
	if err != nil {
		return p, err
	}
	for j := range sn.targets {
		if t := &sn.targets[j]; r.matches(&t.Target) {
			p.count(t, r.Name, above, labels, shown)
		}
	}
	for _, pat := range r.Patterns {
		if designated(sn.targets, pat) == 0 {
			p.Dead = append(p.Dead, deadPattern(sn.targets, pat))
		}
	}
	return p, nil
}

// String écrit le motif comme on le tape.
func (p FleetPattern) String() string {
	if p.Field == "" {
		return p.Glob
	}
	return p.Field + ":" + p.Glob
}

// designated : les cibles qu'un motif désigne.
func designated(ts []TargetSummary, p FleetPattern) int {
	n := 0
	for i := range ts {
		if p.matches(&ts[i].Target) {
			n++
		}
	}
	return n
}

// deadPattern cherche, pour un motif qui ne désigne rien, le voisin le plus probable : le même
// nom sur un autre champ (un nom seul qui est un projet compose : project:nom), sans champ, puis
// suivi de « * » (un préfixe tapé sans étoile). Le premier qui désigne une cible l'emporte.
func deadPattern(ts []TargetSummary, p FleetPattern) DeadPattern {
	d := DeadPattern{Pattern: p.String()}
	var cands []FleetPattern
	for _, f := range append(slices.Clone(fleetFields), "") {
		if f != p.Field {
			cands = append(cands, FleetPattern{Field: f, Glob: p.Glob})
		}
	}
	if !strings.HasSuffix(p.Glob, "*") {
		cands = append(cands, FleetPattern{Field: p.Field, Glob: p.Glob + "*"})
		for _, f := range append(slices.Clone(fleetFields), "") {
			if f != p.Field {
				cands = append(cands, FleetPattern{Field: f, Glob: p.Glob + "*"})
			}
		}
	}
	for _, c := range cands {
		if n := designated(ts, c); n > 0 {
			d.Suggest, d.Suggested = c.String(), n
			return d
		}
	}
	return d
}

// count compte une cible que la règle name désigne.
func (p *RulePreview) count(t *TargetSummary, name string, above []FleetRule, labels bool, shown int) {
	p.Designated++
	if folder, byHand := placedAbove(t, above); !labels && folder != "" && folder != name {
		p.elsewhere(folder, byHand)
		return
	}
	p.Placed++
	if len(p.Names) < shown {
		p.Names = append(p.Names, projectsName(t))
	}
}

// projectsName : une cible nommée comme sur Projets (application Coolify, sinon nom), avec sa
// machine.
func projectsName(t *TargetSummary) string {
	return cmp.Or(t.CoolifyName, t.Name, t.ID) + " (" + t.Node + ")"
}

// placedAbove : le dossier où une cible est déjà rangée, à la main ou par une règle plus haute.
func placedAbove(t *TargetSummary, above []FleetRule) (folder string, byHand bool) {
	if t.OwnFolder != "" {
		return t.OwnFolder, true
	}
	if k := slices.IndexFunc(above, func(a FleetRule) bool { return a.matches(&t.Target) }); k >= 0 {
		return above[k].Name, false
	}
	return "", false
}

func (p *RulePreview) elsewhere(folder string, byHand bool) {
	for k := range p.Elsewhere {
		if e := &p.Elsewhere[k]; e.Folder == folder && e.ByHand == byHand {
			e.N++
			return
		}
	}
	p.Elsewhere = append(p.Elsewhere, RuleElsewhere{Folder: folder, ByHand: byHand, N: 1})
}

// patternFields : les champs des motifs d'une règle, sans doublon, et les préfixes inconnus
// (« projet:x » : écrit comme un champ, mais pris tel quel, il ne désignera sans doute rien).
func patternFields(r FleetRule) (fields, unknown []string) {
	for _, pat := range r.Patterns {
		if !slices.Contains(fields, pat.Field) {
			fields = append(fields, pat.Field)
		}
		if pat.Field != "" {
			continue
		}
		if pre, _, ok := strings.Cut(pat.Glob, ":"); ok && pre != "" && strings.Trim(pre, "abcdefghijklmnopqrstuvwxyz_-") == "" && !slices.Contains(unknown, pre) {
			unknown = append(unknown, pre)
		}
	}
	return fields, unknown
}

// fleet : ce qui range les cibles, lu une fois par instantané.
type fleet struct {
	folders, labels []FleetRule
}

func (s *Store) loadFleet(ctx context.Context) (fleet, error) {
	var folders, labels string
	err := s.db.QueryRowContext(ctx, `SELECT folders, labels FROM fleet_rules WHERE id = 1`).Scan(&folders, &labels)
	if errors.Is(err, sql.ErrNoRows) {
		return fleet{}, nil
	}
	return fleet{ParseFleetRules(folders), ParseFleetRules(labels)}, err
}

// place range une cible : le dossier choisi à la main, sinon la première règle qui la
// désigne ; les étiquettes de toutes les règles qui la désignent, puis celles choisies à la main.
func (fl fleet) place(t *Target, set targetSetting) (folder string, labels []string) {
	folder = set.folder
	if folder == "" {
		if i := slices.IndexFunc(fl.folders, func(r FleetRule) bool { return r.matches(t) }); i >= 0 {
			folder = fl.folders[i].Name
		}
	}
	for _, r := range fl.labels {
		if r.matches(t) && !slices.Contains(labels, r.Name) {
			labels = append(labels, r.Name)
		}
	}
	for _, l := range splitLabels(set.labels) {
		if !slices.Contains(labels, l) {
			labels = append(labels, l)
		}
	}
	return folder, labels
}

// splitLabels lit une liste d'étiquettes séparées par des virgules ou des espaces.
func splitLabels(s string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// SetFleetRules publie les règles effectives (le collecteur, à chaque relecture des
// réglages). Rien n'est écrit si elles n'ont pas changé : une écriture invalide l'instantané.
func (s *Store) SetFleetRules(ctx context.Context, folders, labels string) error {
	var oldF, oldL string
	err := s.db.QueryRowContext(ctx, `SELECT folders, labels FROM fleet_rules WHERE id = 1`).Scan(&oldF, &oldL)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	case oldF == folders && oldL == labels: // rien à écrire : ni verrou ni data_gen
		return nil
	}
	defer s.InvalidateReadCache()
	if folders == "" && labels == "" { // pas de ligne pour rien (aucune règle)
		_, err = s.exec(ctx, `DELETE FROM fleet_rules`)
		return err
	}
	_, err = s.exec(ctx, `INSERT INTO fleet_rules(id, folders, labels) VALUES (1, ?, ?)
		ON CONFLICT(id) DO UPDATE SET folders=excluded.folders, labels=excluded.labels`, folders, labels)
	return err
}

// maxFolderLen borne un nom de dossier ou une liste d'étiquettes saisis à la main.
const maxFolderLen = 200

// SetPlacement range des cibles à la main : leur dossier ("" : rendre la main aux règles) et
// leurs étiquettes en plus de celles des règles.
func (s *Store) SetPlacement(ctx context.Context, targetIDs []string, folder, labels string) error {
	defer s.InvalidateReadCache()
	folder = strings.TrimSpace(folder)
	labels = strings.Join(splitLabels(labels), ",")
	if len(folder) > maxFolderLen || len(labels) > maxFolderLen || folder == NoFolder || strings.ContainsAny(folder, "=;\n") {
		return ErrInvalid
	}
	for _, l := range splitLabels(labels) {
		if err := CheckLabel(l); err != nil {
			return err
		}
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, id := range targetIDs {
			_, err := tx.ExecContext(ctx, `INSERT INTO target_settings(target_id, folder, labels) VALUES (?, ?, ?)
				ON CONFLICT(target_id) DO UPDATE SET folder=excluded.folder, labels=excluded.labels`, id, folder, labels)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// Placement : le dossier et les étiquettes choisis à la main pour une cible.
func (s *Store) Placement(ctx context.Context, targetID string) (folder, labels string, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT folder, labels FROM target_settings WHERE target_id=?`, targetID).Scan(&folder, &labels)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return folder, labels, err
}

// ---- Filtre global ----

type folderKey struct{}

// WithFolder restreint les lectures du contexte aux cibles d'un dossier (NoFolder : celles qui
// n'en ont pas ; "" : toutes).
func WithFolder(ctx context.Context, folder string) context.Context {
	return context.WithValue(ctx, folderKey{}, folder)
}

// FolderScope : le dossier auquel le contexte est restreint ("" : aucun). La limite d'un
// accès (LimitTo) l'emporte sur tout dossier choisi ensuite.
func FolderScope(ctx context.Context) string {
	if f := AccessFolder(ctx); f != "" {
		return f
	}
	f, _ := ctx.Value(folderKey{}).(string)
	return f
}

// InFolder : la cible rangée dans folder appartient-elle au dossier demandé (NoFolder :
// à aucun) ?
func InFolder(folder, want string) bool {
	if want == NoFolder {
		return folder == ""
	}
	return strings.EqualFold(folder, want)
}

// HasScope dit si une cible présente est dans le dossier (NoFolder : sans dossier) et porte
// l'étiquette ("" : peu importe), sans le filtre du contexte : un dossier renommé ou vidé,
// une étiquette retirée n'en ont plus.
func (s *Store) HasScope(ctx context.Context, folder, label string) (bool, error) {
	sn, err := s.snapAll(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(sn.targets, func(t TargetSummary) bool { return inScope(t.Folder, t.Labels, folder, label) }), nil
}

type labelKey struct{}

// WithLabel restreint les lectures du contexte aux cibles qui portent cette étiquette ("" :
// toutes). Se combine avec WithFolder.
func WithLabel(ctx context.Context, label string) context.Context {
	return context.WithValue(ctx, labelKey{}, label)
}

// LabelScope : l'étiquette à laquelle le contexte est restreint ("" : aucune).
func LabelScope(ctx context.Context) string {
	l, _ := ctx.Value(labelKey{}).(string)
	return l
}

// HasLabel : la cible porte-t-elle l'étiquette (sans tenir compte de la casse) ?
func HasLabel(labels []string, want string) bool {
	return slices.ContainsFunc(labels, func(l string) bool { return strings.EqualFold(l, want) })
}

// inScope : une cible de ce dossier et de ces étiquettes est-elle dans la restriction ?
func inScope(folder string, labels []string, wantFolder, wantLabel string) bool {
	return (wantFolder == "" || InFolder(folder, wantFolder)) && (wantLabel == "" || HasLabel(labels, wantLabel))
}

// snap renvoie l'instantané, restreint au dossier et à l'étiquette du contexte s'il y en a.
func (s *Store) snap(ctx context.Context) (*snapshot, error) {
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, err
	}
	if f, l := FolderScope(ctx), LabelScope(ctx); f != "" || l != "" {
		return sn.inFolder(f, l), nil
	}
	return sn, nil
}

// maxFolderSubs borne les instantanés dérivés gardés par instantané.
const maxFolderSubs = 64

// folderSubs : les instantanés dérivés d'un instantané, un par dossier demandé.
type folderSubs struct {
	mu   sync.Mutex
	subs map[string]*snapshot
}

// inFolder dérive l'instantané des cibles d'un dossier et d'une étiquette ("" : sans
// restriction de ce côté) : mêmes constats (copiés, leurs parties partagées ne le sont pas),
// mêmes fiches, calculs de vue (vue d'ensemble, plan) refaits.
func (sn *snapshot) inFolder(folder, label string) *snapshot {
	key := strings.ToLower(folder) + "\x00" + strings.ToLower(label)
	sn.folders.mu.Lock()
	defer sn.folders.mu.Unlock()
	if sub := sn.folders.subs[key]; sub != nil {
		return sub
	}
	sub := &snapshot{scope: Scope{Folder: folder, Label: label}, gen: sn.gen, startedAt: sn.startedAt, builtAt: sn.builtAt, feeds: sn.feeds, byTarget: map[string][]int{}, byVuln: map[string][]int{}, services: map[string][]HostService{}}
	for _, t := range sn.targets {
		if inScope(t.Folder, t.Labels, folder, label) {
			sub.targets = append(sub.targets, t)
			if svc, ok := sn.services[t.ID]; ok {
				sub.services[t.ID] = svc
			}
			sub.sources = append(sub.sources, sourcesOf(sn.sources, t)...)
		}
	}
	for _, t := range sn.osTargets {
		if inScope(t.ft.Folder, t.ft.Labels, folder, label) {
			sub.osTargets = append(sub.osTargets, t)
		}
	}
	for i := range sn.findings {
		f := &sn.findings[i]
		if !inScope(f.Folder, f.Labels, folder, label) {
			continue
		}
		sub.byTarget[f.TargetID] = append(sub.byTarget[f.TargetID], len(sub.findings))
		sub.byVuln[f.VulnID] = append(sub.byVuln[f.VulnID], len(sub.findings))
		sub.findings = append(sub.findings, *f)
	}
	if sn.folders.subs == nil {
		sn.folders.subs = map[string]*snapshot{}
	}
	if len(sn.folders.subs) < maxFolderSubs { // un nom de dossier vient de l'adresse : borné
		sn.folders.subs[key] = sub
	}
	return sub
}

// Unfiled : les cibles présentes rangées dans aucun dossier (sans le filtre du contexte), les
// premières nommées comme sur Projets (shown au plus), et combien sont rangées.
type Unfiled struct {
	N, Filed int
	Names    []string
}

// UnfiledTargets dit ce qui reste sans dossier d'après les règles rules (la liste enregistrée,
// comme les aperçus de règles, et non celle que le collecteur a déjà publiée : juste après un
// ajout, une cible rangée par la nouvelle règle n'est plus comptée sans dossier), et les choix
// à la main.
func (s *Store) UnfiledTargets(ctx context.Context, rules string, shown int) (Unfiled, error) {
	var u Unfiled
	sn, err := s.snapAll(ctx)
	if err != nil {
		return u, err
	}
	parsed := ParseFleetRules(rules)
	for i := range sn.targets {
		t := &sn.targets[i]
		if folder, _ := placedAbove(t, parsed); folder != "" {
			u.Filed++
			continue
		}
		u.N++
		if len(u.Names) < shown {
			u.Names = append(u.Names, projectsName(t))
		}
	}
	return u, nil
}

// Folder résume un dossier.
type Folder struct {
	Name    string
	Targets int
}

// Folders liste les dossiers des cibles présentes, dans l'ordre alphabétique (sans le filtre
// du contexte) ; pour un accès limité à un dossier, ce dossier seul.
func (s *Store) Folders(ctx context.Context, sc Scope) ([]Folder, error) {
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	var out []Folder
	for _, t := range sn.targets {
		if t.Folder == "" || (sc.Limited && !InFolder(t.Folder, sc.Folder)) {
			continue
		}
		i, ok := idx[t.Folder]
		if !ok {
			i = len(out)
			idx[t.Folder] = i
			out = append(out, Folder{Name: t.Folder})
		}
		out[i].Targets++
	}
	slices.SortFunc(out, func(a, b Folder) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out, nil
}

// FolderChanges compte les failles pertinentes apparues et disparues depuis from sur les cibles
// du dossier du contexte (voir WithFolder) : le rapport de la semaine d'une destination
// réservée à un dossier. Une cible retirée depuis n'y compte plus.
func (s *Store) FolderChanges(ctx context.Context, from time.Time) (resolved, appeared int, err error) {
	sn, err := s.snap(ctx)
	if err != nil {
		return 0, 0, err
	}
	in := make(map[string]bool, len(sn.targets))
	for _, t := range sn.targets {
		in[t.ID] = true
	}
	err = s.each(ctx, `SELECT target_id, kind FROM history_events WHERE relevance = ? AND at >= ?`, func(r *sql.Rows) error {
		var id, kind string
		if err := r.Scan(&id, &kind); err != nil {
			return err
		}
		switch {
		case !in[id]:
		case kind == EventNew:
			appeared++
		case Resolves(kind):
			resolved++
		}
		return nil
	}, relevance.Relevant, from.UTC().Format(time.RFC3339))
	return resolved, appeared, err
}
