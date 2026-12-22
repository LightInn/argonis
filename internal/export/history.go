package export

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// Event est un événement de l'historique à plat, tel qu'il sort : une faille apparue ou disparue, une
// décision, ou ce qui n'est pas une faille (geste accompli, PR, intrusion, version d'Argonis).
type Event struct {
	At            time.Time `json:"at"`
	Kind          string    `json:"kind"`
	Label         string    `json:"label"`
	Cause         string    `json:"cause"`
	VulnID        string    `json:"vuln_id"`
	Severity      string    `json:"severity"`
	Priority      int       `json:"priority"`
	KEV           bool      `json:"kev"`
	Relevance     string    `json:"relevance"`
	Node          string    `json:"node"`
	Project       string    `json:"project"`
	TargetID      string    `json:"target_id"`
	Target        string    `json:"target"`
	Package       string    `json:"package"`
	Version       string    `json:"version"`
	ToVersion     string    `json:"to_version"`
	OpenedAt      string    `json:"opened_at"`
	Count         int       `json:"count"`          // failles comptées par l'événement (1 pour une faille)
	CountRelevant int       `json:"count_relevant"` // dont pertinentes
	Status        string    `json:"status"`
	Note          string    `json:"note"`
	Title         string    `json:"title"`
	URL           string    `json:"url"`
}

var eventHeader = []string{
	"date", "genre", "libelle", "cause", "faille", "severite", "priorite", "exploitee_kev", "pertinence", "machine", "projet", "cible_id", "cible",
	"paquet", "version", "vers", "ouverte_le", "failles", "failles_pertinentes", "statut", "note", "titre", "lien",
}

func (e Event) record() []string {
	rec := []string{
		stamp(e.At), e.Kind, e.Label, e.Cause, e.VulnID, e.Severity, strconv.Itoa(e.Priority), strconv.FormatBool(e.KEV), e.Relevance, e.Node, e.Project, e.TargetID, e.Target,
		e.Package, e.Version, e.ToVersion, e.OpenedAt, strconv.Itoa(e.Count), strconv.Itoa(e.CountRelevant), e.Status, e.Note, e.Title, e.URL,
	}
	for i := range rec {
		rec[i] = Cell(rec[i])
	}
	return rec
}

func fromHistory(e *store.HistoryEvent) Event {
	node, _, _ := strings.Cut(e.TargetID, "/")
	x := Event{
		At: e.At.UTC(), Kind: e.Kind, Label: e.Label(), Cause: store.CauseLabel(e.Cause), VulnID: e.VulnID, Severity: e.Severity, Priority: e.Priority, KEV: e.KEV,
		Relevance: e.Relevance, Node: node, Project: e.Project, TargetID: e.TargetID, Target: e.TargetName, Package: e.Package, Version: e.Version, ToVersion: e.ToVersion,
		OpenedAt: stamp(e.OpenedAt), Count: e.Count, CountRelevant: e.CountRelevant, Status: e.Status, Note: e.Note, Title: e.ActionTitle,
	}
	if x.Count == 0 && e.VulnID != "" && e.Kind != store.EventTriage {
		x.Count = 1
		if e.Relevance == "relevant" {
			x.CountRelevant = 1
		}
	}
	return x
}

// History écrit le journal dans le format demandé (sep : voir NewWriter), le plus récent d'abord.
func History(w io.Writer, format string, sep rune, evs []store.HistoryEvent, logs []store.HistoryGroup) error {
	out := make([]Event, 0, len(evs)+len(logs))
	for i := range evs {
		out = append(out, fromHistory(&evs[i]))
	}
	for i := range logs {
		g := &logs[i]
		out = append(out, Event{
			At: g.At.UTC(), Kind: g.Kind, Label: g.Label(), Node: g.Node, Project: g.Project, Count: g.Count, Status: g.Status, Note: g.Note, Title: g.Title, URL: g.Link,
		})
	}
	slices.SortStableFunc(out, func(a, b Event) int { return b.At.Compare(a.At) })
	x, err := newWriter(w, format, sep, eventHeader)
	if err != nil {
		return err
	}
	for _, e := range out {
		if err := x.write(e); err != nil {
			return err
		}
	}
	return x.Close()
}
