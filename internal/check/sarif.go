package check

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// SARIF 2.1.0, écrit à la main (aucune dépendance), pour GitHub code scanning : une règle
// par faille, un résultat par paquet touché. GitHub lit la gravité dans la propriété
// security-severity de la règle (score CVSS) et le niveau du résultat.
const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	toolURI      = "https://github.com/LightInn/argonis"
)

// Niveaux d'un résultat SARIF.
const (
	sarifError   = "error"
	sarifWarning = "warning"
	sarifNote    = "note"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	HelpURI          string         `json:"helpUri"`
	Help             sarifText      `json:"help"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	BaselineState       string             `json:"baselineState,omitempty"` // avec --baseline : new ou unchanged
	Properties          sarifResultProps   `json:"properties"`
}

// sarifSuppression : une exception (.argonis-ignore, --ignore) qui écarte le résultat.
type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification"`
}

type sarifResultProps struct {
	Priority  int    `json:"priority"`
	Level     string `json:"priorityLevel"`
	Relevance string `json:"relevance"`
	KEV       bool   `json:"kev"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Fixed     string `json:"fixed,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// Version d'Argonis écrite dans le SARIF (fixée par la commande).
var Version = "dev"

func writeSARIF(w io.Writer, r *Result, all bool) error {
	run := newSARIFRun()
	r.addSARIF(&run, map[string]bool{}, all)
	return encode(w, sarifLog{Version: sarifVersion, Schema: sarifSchema, Runs: []sarifRun{run}})
}

func newSARIFRun() sarifRun {
	return sarifRun{
		Tool:    sarifTool{Driver: sarifDriver{Name: "Argonis", InformationURI: toolURI, Version: Version, Rules: []sarifRule{}}},
		Results: []sarifResult{},
	}
}

// addSARIF ajoute les constats du résultat à run ; rules : les failles qui ont déjà leur règle.
func (r *Result) addSARIF(run *sarifRun, rules map[string]bool, all bool) {
	block := map[*store.Finding]bool{}
	for _, f := range r.Blocking {
		block[f] = true
	}
	ignored := map[*store.Finding]*Ignore{}
	for _, x := range r.Ignored {
		ignored[x.Finding] = x.Rule
	}
	for _, f := range r.listed(all) {
		if !rules[f.VulnID] {
			rules[f.VulnID] = true
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, ruleOf(f))
		}
		res := r.resultOf(f, block[f])
		if bl := r.Options.Baseline; bl != nil {
			res.BaselineState = "new"
			if bl.has(ProjectKey(r.Options), f.VulnID, f.CVEs, f.Ecosystem, f.Package) {
				res.BaselineState = "unchanged"
			}
		}
		if x := ignored[f]; x != nil {
			res.Suppressions = []sarifSuppression{{Kind: "external", Justification: x.Reason + " (" + x.Source + ")"}}
		}
		run.Results = append(run.Results, res)
	}
}

func ruleOf(f *store.Finding) sarifRule {
	short := f.Summary
	if short == "" {
		short = f.VulnID + " dans " + f.Package
	}
	full := short
	if len(f.CVEs) > 0 {
		full += " (" + strings.Join(f.CVEs, ", ") + ")"
	}
	url := "https://osv.dev/vulnerability/" + f.VulnID
	tags := []string{"security", "vulnerability"}
	if f.Impact != "" {
		tags = append(tags, f.Impact)
	}
	return sarifRule{
		ID: f.VulnID, Name: f.VulnID,
		ShortDescription: sarifText{Text: short}, FullDescription: sarifText{Text: full},
		HelpURI: url, Help: sarifText{Text: full + "\n" + url},
		Properties: sarifRuleProps{Tags: tags, SecuritySeverity: securitySeverity(f.Score, f.Severity)},
	}
}

// securitySeverity : le score CVSS, ou à défaut un score représentatif du niveau déclaré
// (GitHub range critique ≥ 9, haute ≥ 7, moyenne ≥ 4).
func securitySeverity(score float64, severity string) string {
	if score <= 0 {
		switch severity {
		case osv.Critical:
			score = 9.5
		case osv.High:
			score = 8
		case osv.Medium:
			score = 5.5
		case osv.Low:
			score = 2
		default:
			return ""
		}
	}
	return strconv.FormatFloat(score, 'f', 1, 64)
}

func (r *Result) resultOf(f *store.Finding, blocking bool) sarifResult {
	level := sarifWarning
	switch {
	case blocking:
		level = sarifError
	case f.Relevance != relevance.Relevant:
		level = sarifNote
	}
	msg := fmt.Sprintf("%s %s est touché par %s", f.Package, f.Version, f.VulnID)
	if f.Summary != "" {
		msg += " : " + f.Summary
	}
	if f.Fixed != "" {
		msg += ". Corrigé en " + f.Fixed
	} else {
		msg += ". Aucun correctif publié"
	}
	msg += fmt.Sprintf(". Priorité %d (%s), %s.", f.Priority, f.Level(), f.RelevanceLabel())
	if f.KEV {
		msg += " Exploitée en vrai (KEV)."
	}
	loc := r.location(f)
	if loc == "" {
		loc = "."
	}
	return sarifResult{
		RuleID: f.VulnID, Level: level, Message: sarifText{Text: msg},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: loc}, Region: sarifRegion{StartLine: 1},
		}}},
		PartialFingerprints: map[string]string{"argonis/v1": f.VulnID + "|" + f.Ecosystem + "|" + f.Package + "|" + loc},
		Properties: sarifResultProps{
			Priority: f.Priority, Level: f.Level(), Relevance: f.Relevance, KEV: f.KEV,
			Package: f.Package, Version: f.Version, Fixed: f.Fixed,
		},
	}
}
