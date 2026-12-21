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
	_, err := parseFleetRule(l)
	return err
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

// RuleTargets : les cibles présentes qu'une règle de dossier ou d'étiquette désigne, les
// premières nommées (au plus shown), et leur nombre. L'aperçu d'une règle, saisie ou enregistrée :
// pour un dossier, une cible déjà rangée par une règle plus haute ou à la main compte quand même.
// Une règle mal formée ne désigne rien (la saisie les refuse, voir CheckFleetRule).
func (s *Store) RuleTargets(ctx context.Context, line string, shown int) (names []string, total int, err error) {
	r, _ := parseFleetRule(line) // mal formée : vide
	if r.Name == "" {
		return nil, 0, nil
	}
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, 0, err
	}
	for i := range sn.targets {
		t := &sn.targets[i].Target
		if !r.matches(t) {
			continue
		}
		total++
		if len(names) < shown {
			names = append(names, cmp.Or(t.Name, t.ID)+" ("+t.Node+")")
		}
	}
	return names, total, nil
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

// FolderScope : le dossier auquel le contexte est restreint ("" : aucun).
func FolderScope(ctx context.Context) string {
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
	sub := &snapshot{gen: sn.gen, builtAt: sn.builtAt, feeds: sn.feeds, byTarget: map[string][]int{}, byVuln: map[string][]int{}, services: map[string][]HostService{}}
	for _, t := range sn.targets {
		if inScope(t.Folder, t.Labels, folder, label) {
			sub.targets = append(sub.targets, t)
			if svc, ok := sn.services[t.ID]; ok {
				sub.services[t.ID] = svc
			}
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

// Folder résume un dossier.
type Folder struct {
	Name    string
	Targets int
}

// Folders liste les dossiers des cibles présentes, dans l'ordre alphabétique (sans le filtre
// du contexte).
func (s *Store) Folders(ctx context.Context) ([]Folder, error) {
	sn, err := s.snapAll(ctx)
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	var out []Folder
	for _, t := range sn.targets {
		if t.Folder == "" {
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
