// Package export écrit les constats dans des formats à emporter : CSV pour un tableur,
// JSON pour un script. La commande `argonis export`, le lien de la page Failles et la
// sortie JSON d'`argonis check` en partagent les colonnes.
package export

import (
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// Formats acceptés.
const (
	FormatCSV  = "csv"
	FormatJSON = "json"
)

// Row est un constat à plat, tel qu'il sort.
type Row struct {
	VulnID     string             `json:"vuln_id"`
	CVEs       []string           `json:"cves"`
	Summary    string             `json:"summary"`
	Severity   string             `json:"severity"`
	Score      float64            `json:"score"`
	Priority   int                `json:"priority"`
	Level      string             `json:"priority_level"`
	KEV        bool               `json:"kev"`
	EPSS       float64            `json:"epss"`
	Impact     string             `json:"impact"`
	Relevance  string             `json:"relevance"`
	Reasons    []relevance.Reason `json:"relevance_reasons"`
	Stage      string             `json:"stage"`
	Status     string             `json:"status"`
	TargetID   string             `json:"target_id"`
	Target     string             `json:"target"`
	Node       string             `json:"node"`
	Project    string             `json:"project"`
	Ecosystem  string             `json:"ecosystem"`
	Package    string             `json:"package"`
	Version    string             `json:"version"`
	Fixed      string             `json:"fixed"`
	Locations  []string           `json:"locations"`
	FirstSeen  time.Time          `json:"first_seen"`
	OSVURL     string             `json:"url"`
	Dismissed  bool               `json:"dismissed"`
	Dependency string             `json:"dependency"`
	DirectDeps []string           `json:"via"`

	// Pour un audit : où est la cible, et la décision de suivi (justification, échéance d'un
	// report, date et auteur ; vides sans décision).
	Folder        string   `json:"folder"`
	Cluster       string   `json:"cluster"`
	Labels        []string `json:"labels"`
	DecisionNote  string   `json:"decision_note"`
	DecisionUntil string   `json:"decision_until"`
	DecisionAt    string   `json:"decision_at"`
	DecisionBy    string   `json:"decision_by"`
	// La décision prise sur le geste entier qui corrige le constat (null : aucune en vigueur).
	// Elle ne change pas le statut du constat.
	ActionDecision *GesteDecision `json:"action_decision"`
}

// GesteDecision : une décision en vigueur sur un geste entier.
type GesteDecision struct {
	ActionID string `json:"action_id"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Note     string `json:"note"`
	Until    string `json:"until"`
	At       string `json:"at"`
	By       string `json:"by"`
}

// gesteDecision : la décision d'un geste, telle qu'elle sort (nil : aucune qui tienne).
func gesteDecision(a *store.Action) *GesteDecision {
	if a == nil || !a.Decided() {
		return nil
	}
	d := a.Decision
	return &GesteDecision{ActionID: a.ID, Title: a.Title, Status: d.Status, Note: d.Note, Until: stamp(d.Until), At: stamp(d.DecidedAt), By: d.DecidedBy}
}

// Audit : ce que l'export ajoute aux constats pour un audit (LoadAudit).
type Audit struct {
	Decisions map[store.DecisionKey]store.Decision // date et auteur des décisions de suivi
	Gestes    map[store.DecisionKey]*store.Action  // geste décidé qui tait le constat
}

// LoadAudit lit, pour ces constats, la date et l'auteur de leurs décisions et les décisions
// des gestes qui les corrigent, dans le périmètre du contexte (celui des constats).
func LoadAudit(ctx context.Context, st *store.Store, found []*store.Finding) (Audit, error) {
	var a Audit
	var err error
	if a.Decisions, err = st.DecisionsOf(ctx, found); err != nil {
		return a, err
	}
	plan, err := st.Actions(ctx, "", "")
	if err != nil {
		return a, err
	}
	a.Gestes = plan.DecidedGestes(found)
	return a, nil
}

// audited : la ligne d'un constat, avec ce que l'audit en sait.
func (a Audit) audited(f *store.Finding) Row {
	k := store.DecisionKey{TargetID: f.TargetID, VulnID: f.VulnID}
	r := FromFinding(f).WithDecision(a.Decisions[k])
	r.ActionDecision = gesteDecision(a.Gestes[k])
	return r
}

// stamp : une date en RFC 3339 UTC, "" pour zéro.
func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// WithDecision ajoute la date et l'auteur de la décision du constat (store.DecisionsOf).
func (r Row) WithDecision(d store.Decision) Row {
	r.DecisionAt, r.DecisionBy = stamp(d.At), d.By
	return r
}

// FromFinding met un constat à plat. Il ne modifie pas le constat (ses parties sont partagées).
func FromFinding(f *store.Finding) Row {
	return Row{
		VulnID:     f.VulnID,
		CVEs:       nonNil(f.CVEs),
		Summary:    f.Summary,
		Severity:   f.Severity,
		Score:      f.Score,
		Priority:   f.Priority,
		Level:      f.Level(),
		KEV:        f.KEV,
		EPSS:       f.EPSS,
		Impact:     f.Impact,
		Relevance:  f.Relevance,
		Reasons:    nonNil(f.Reasons),
		Stage:      f.Stage(),
		Status:     f.Status,
		TargetID:   f.TargetID,
		Target:     f.TargetName,
		Node:       f.Node,
		Project:    f.Project,
		Ecosystem:  f.Ecosystem,
		Package:    f.Package,
		Version:    f.Version,
		Fixed:      f.Fixed,
		Locations:  nonNil(f.Locations),
		FirstSeen:  f.FirstSeen,
		OSVURL:     "https://osv.dev/vulnerability/" + f.VulnID,
		Dismissed:  f.Dismissed(),
		Dependency: f.Dep,
		DirectDeps: nonNil(f.Via),

		Folder:        f.Folder,
		Cluster:       cmp.Or(store.ClusterOf(f.Deploy), store.NodeCluster(f.Kind, f.Deploy)), // un pod, ou un nœud
		Labels:        nonNil(f.Labels),
		DecisionNote:  f.Note,
		DecisionUntil: stamp(f.Until),
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// header : les colonnes du CSV, dans l'ordre.
var header = []string{
	"priorite", "niveau", "pertinence", "raisons", "faille", "cve", "severite", "cvss", "exploitee_kev", "epss",
	"impact", "etape", "statut", "cible", "machine", "projet", "ecosysteme", "paquet", "version", "corrigee_en",
	"emplacements", "vue_le", "resume", "lien",
	// ajoutées (v0.20) : à la fin, pour ne pas décaler les colonnes qu'un script lit par rang
	"dossier", "cluster", "etiquettes", "decision_note", "decision_echeance", "decision_le", "decision_par",
	"geste", "geste_statut", "geste_note", "geste_echeance", "geste_decide_le", "geste_decide_par",
}

func (r Row) record() []string {
	reasons := make([]string, len(r.Reasons))
	for i, x := range r.Reasons {
		reasons[i] = x.Text
	}
	g := r.ActionDecision
	if g == nil {
		g = &GesteDecision{}
	}
	rec := []string{
		strconv.Itoa(r.Priority), r.Level, r.Relevance, strings.Join(reasons, " | "), r.VulnID, strings.Join(r.CVEs, " "),
		r.Severity, strconv.FormatFloat(r.Score, 'f', 1, 64), strconv.FormatBool(r.KEV), strconv.FormatFloat(r.EPSS, 'f', 5, 64),
		r.Impact, r.Stage, r.Status, r.Target, r.Node, r.Project, r.Ecosystem, r.Package, r.Version, r.Fixed,
		strings.Join(r.Locations, " "), stamp(r.FirstSeen), r.Summary, r.OSVURL,
		r.Folder, r.Cluster, strings.Join(r.Labels, " "), r.DecisionNote, r.DecisionUntil, r.DecisionAt, r.DecisionBy,
		g.Title, g.Status, g.Note, g.Until, g.At, g.By,
	}
	for i := range rec {
		rec[i] = Cell(rec[i])
	}
	return rec
}

// Cell neutralise une cellule qu'un tableur prendrait pour une formule (=, +, -, @, tabulation,
// retour chariot en tête) : une apostrophe devant la fait lire comme du texte. Un nom de paquet,
// un résumé d'avis ou un nom de conteneur viennent de l'extérieur et ne doivent rien exécuter
// à l'ouverture du fichier.
func Cell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r', '\n':
		return "'" + s
	}
	return s
}

// Writer écrit des constats un à un, sans les garder tous en mémoire.
type Writer struct {
	format string
	w      io.Writer
	csv    *csv.Writer
	n      int
}

// BOM : marque d'ordre des octets UTF-8, écrite en tête du CSV pour Excel seulement (séparateur
// « ; ») : sans elle, un Excel réglé en français lit le fichier en Windows-1252 (« ExploitÃ©e »).
// Elle n'est pas écrite ailleurs : encoding/csv, comme le module csv de Python sans utf-8-sig,
// la garde dans le nom de la première colonne (« \ufeffpriorite »), qu'un script ne trouve plus.
const BOM = "\uFEFF"

// ParseSep lit un séparateur de colonnes CSV : « , » (par défaut), « ; » (Excel en français)
// ou une tabulation (« tab »).
func ParseSep(s string) (rune, error) {
	switch s {
	case "", ",":
		return ',', nil
	case ";":
		return ';', nil
	case "tab", "\t", "\\t":
		return '\t', nil
	}
	return 0, fmt.Errorf("séparateur %q : « , », « ; » ou « tab »", s)
}

// NewWriter prépare l'écriture dans le format demandé ; sep ne vaut que pour le CSV (0 : virgule ;
// « ; » : pour Excel, avec la marque BOM).
func NewWriter(w io.Writer, format string, sep rune) (*Writer, error) {
	return newWriter(w, format, sep, header)
}

func newWriter(w io.Writer, format string, sep rune, header []string) (*Writer, error) {
	switch format {
	case FormatCSV:
		if sep == ';' {
			if _, err := io.WriteString(w, BOM); err != nil {
				return nil, err
			}
		}
		cw := csv.NewWriter(w)
		if sep != 0 {
			cw.Comma = sep
		}
		if err := cw.Write(header); err != nil {
			return nil, err
		}
		return &Writer{format: format, w: w, csv: cw}, nil
	case FormatJSON:
		if _, err := io.WriteString(w, "["); err != nil {
			return nil, err
		}
		return &Writer{format: format, w: w}, nil
	}
	return nil, fmt.Errorf("format %q inconnu : csv ou json", format)
}

// Write ajoute un constat.
func (x *Writer) Write(r Row) error { return x.write(r) }

// line : ce qui s'écrit en ligne de CSV ou en objet JSON.
type line interface{ record() []string }

func (x *Writer) write(r line) error {
	if x.csv != nil {
		x.n++
		return x.csv.Write(r.record())
	}
	sep := ",\n"
	if x.n == 0 {
		sep = "\n"
	}
	x.n++
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(x.w, sep); err != nil {
		return err
	}
	_, err = x.w.Write(b)
	return err
}

// Close termine le fichier.
func (x *Writer) Close() error {
	if x.csv != nil {
		x.csv.Flush()
		return x.csv.Error()
	}
	end := "\n]\n"
	if x.n == 0 {
		end = "]\n"
	}
	_, err := io.WriteString(x.w, end)
	return err
}

// ContentType donne le type MIME d'un format.
func ContentType(format string) string {
	if format == FormatCSV {
		return "text/csv; charset=utf-8"
	}
	return "application/json"
}

// NoLimit : une limite que l'export n'atteint pas (sans limite, Findings s'arrête à 500).
const NoLimit = 1 << 30

// Filter : les constats à exporter. Par défaut les pertinents non écartés, comme la page
// Failles ; all : tous, bruit et constats écartés compris.
func Filter(all bool) store.FindingFilter {
	if all {
		return store.FindingFilter{All: true, Limit: NoLimit}
	}
	return store.FindingFilter{Relevance: relevance.Relevant, Limit: NoLimit}
}

// Findings écrit des constats dans le format demandé (sep : voir NewWriter), avec ce que
// l'audit en sait (LoadAudit ; vide : rien).
func Findings(w io.Writer, format string, sep rune, found []*store.Finding, audit Audit) error {
	x, err := NewWriter(w, format, sep)
	if err != nil {
		return err
	}
	for _, f := range found {
		if err := x.Write(audit.audited(f)); err != nil {
			return err
		}
	}
	return x.Close()
}
