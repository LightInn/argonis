// Package notify envoie les alertes : un message par analyse et par destination,
// qui résume les nouvelles failles au-dessus du seuil de priorité. Chaque faille
// n'est signalée qu'une fois par destination, sauf si sa priorité monte d'un niveau.
package notify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/store"
)

// Kinds de destination.
const (
	Discord = "discord"
	Slack   = "slack"
	Ntfy    = "ntfy"
	JSON    = "json"
)

// Hook est une destination d'alerte.
type Hook struct {
	Kind string
	URL  string
}

// ID identifie la destination sans révéler son adresse (qui contient souvent un secret).
func (h Hook) ID() string {
	sum := sha256.Sum256([]byte(h.URL))
	return hex.EncodeToString(sum[:6])
}

// Name décrit la destination pour les journaux, sans son secret.
func (h Hook) Name() string {
	u, err := url.Parse(h.URL)
	if err != nil {
		return h.Kind
	}
	return h.Kind + " " + u.Host
}

// ParseHooks lit ARGONIS_WEBHOOKS : des adresses séparées par des espaces ou des
// virgules, avec un préfixe facultatif discord:, slack:, ntfy: ou json:. Sans préfixe,
// le type est déduit de l'adresse.
func ParseHooks(s string) ([]Hook, error) {
	var out []Hook
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\t' }) {
		h := Hook{URL: f}
		for _, k := range []string{Discord, Slack, Ntfy, JSON} {
			if rest, ok := strings.CutPrefix(f, k+":"); ok && strings.HasPrefix(rest, "http") {
				h = Hook{Kind: k, URL: rest}
			}
		}
		u, err := url.Parse(h.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return nil, fmt.Errorf("webhook invalide : %q (adresse http(s) attendue)", redact(f))
		}
		if h.Kind == "" {
			switch {
			case strings.HasSuffix(u.Host, "discord.com") || strings.HasSuffix(u.Host, "discordapp.com"):
				h.Kind = Discord
			case u.Host == "hooks.slack.com":
				h.Kind = Slack
			case strings.Contains(u.Host, "ntfy"):
				h.Kind = Ntfy
			default:
				h.Kind = JSON
			}
		}
		out = append(out, h)
	}
	return out, nil
}

func redact(s string) string {
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.Index(rest, "/"); j >= 0 {
			return s[:i+3] + rest[:j] + "/…"
		}
	}
	return "…"
}

// Alert est le contenu d'un message.
type Alert struct {
	Title    string
	Findings []store.Finding
	More     int    // constats en plus de ceux listés
	Link     string // adresse du dashboard, facultative
	Test     bool
}

// Sender envoie les messages.
type Sender struct {
	HTTP *http.Client
	UA   string
}

// NewSender renvoie un expéditeur avec un délai raisonnable.
func NewSender(version string) *Sender {
	return &Sender{HTTP: &http.Client{Timeout: 20 * time.Second}, UA: "argonis/" + version}
}

// Send poste l'alerte vers la destination.
func (s *Sender) Send(ctx context.Context, h Hook, a Alert) error {
	text := Text(a)
	var body []byte
	ctype := "application/json"
	headers := map[string]string{}
	switch h.Kind {
	case Discord:
		if len(text) > 1900 {
			text = text[:1900] + "…"
		}
		body, _ = json.Marshal(map[string]any{"content": text, "allowed_mentions": map[string]any{"parse": []string{}}})
	case Slack:
		body, _ = json.Marshal(map[string]string{"text": text})
	case Ntfy:
		ctype = "text/plain; charset=utf-8"
		body = []byte(strings.TrimPrefix(text, a.Title+"\n"))
		headers["Title"] = a.Title
		headers["Tags"] = "warning"
		headers["Priority"] = "high"
		if a.Test {
			headers["Priority"] = "default"
		}
		if a.Link != "" {
			headers["Click"] = a.Link
		}
	default:
		type item struct {
			Target   string   `json:"target"`
			Node     string   `json:"node"`
			Package  string   `json:"package"`
			Version  string   `json:"version"`
			Vuln     string   `json:"vuln"`
			CVEs     []string `json:"cves"`
			Severity string   `json:"severity"`
			Priority int      `json:"priority"`
			Level    string   `json:"level"`
			KEV      bool     `json:"kev"`
			EPSS     float64  `json:"epss"`
			Exposed  bool     `json:"exposed"`
			Fixed    string   `json:"fixed"`
		}
		items := []item{}
		for _, f := range a.Findings {
			items = append(items, item{Target: displayName(f), Node: f.Node, Package: f.Package, Version: f.Version,
				Vuln: f.VulnID, CVEs: f.CVEs, Severity: f.Severity, Priority: f.Priority, Level: f.Level(),
				KEV: f.KEV, EPSS: f.EPSS, Exposed: f.Exposed, Fixed: f.Fixed})
		}
		body, _ = json.Marshal(map[string]any{"source": "argonis", "title": a.Title, "text": text,
			"test": a.Test, "findings": items, "more": a.More, "link": a.Link})
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", s.UA)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := s.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s : %w", h.Name(), stripURL(err))
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("%s : HTTP %d", h.Name(), res.StatusCode)
	}
	return nil
}

// stripURL retire l'adresse (et son secret) des erreurs réseau.
func stripURL(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

func displayName(f store.Finding) string {
	name := f.TargetName
	if f.CoolifyName != "" {
		name = f.CoolifyName
		if f.CoolifyProject != "" {
			name = f.CoolifyProject + " / " + name
		}
	}
	return name
}

// Text met l'alerte en forme (Markdown léger, lisible aussi en texte brut).
func Text(a Alert) string {
	var b strings.Builder
	b.WriteString(a.Title + "\n")
	if a.Test {
		b.WriteString("Les alertes Argonis arrivent bien ici.\n")
	}
	for _, f := range a.Findings {
		var tags []string
		if f.KEV {
			tags = append(tags, "exploitée (KEV)")
		}
		if f.Ransomware {
			tags = append(tags, "rançongiciels")
		}
		if f.EPSS >= 0.01 {
			tags = append(tags, fmt.Sprintf("EPSS %.0f %%", f.EPSS*100))
		}
		if f.Exposed {
			tags = append(tags, "exposée")
		}
		fix := "pas de correctif"
		if f.Fixed != "" {
			fix = "corrigé en " + f.Fixed
		}
		id := f.VulnID
		if len(f.CVEs) > 0 && f.CVEs[0] != id {
			id += " (" + f.CVEs[0] + ")"
		}
		fmt.Fprintf(&b, "• [%s %d] %s sur %s (%s) : %s %s, %s", f.Level(), f.Priority, id, displayName(f), f.Node,
			f.Package, f.Version, fix)
		if len(tags) > 0 {
			b.WriteString(" · " + strings.Join(tags, ", "))
		}
		b.WriteString("\n")
	}
	if a.More > 0 {
		fmt.Fprintf(&b, "… et %d autres.\n", a.More)
	}
	if a.Link != "" {
		b.WriteString(a.Link + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// MaxListed est le nombre de constats détaillés dans un message.
const MaxListed = 10

// Notifier envoie les nouvelles failles au-dessus du seuil.
type Notifier struct {
	Store  *store.Store
	Sender *Sender
	Hooks  []Hook
	Min    string // niveau minimal (store.PriorityUrgent par défaut)
	Link   string
}

// Run envoie, pour chaque destination, les failles pas encore signalées.
func (n *Notifier) Run(ctx context.Context) error {
	if len(n.Hooks) == 0 {
		return nil
	}
	min := n.Min
	if min == "" {
		min = store.PriorityUrgent
	}
	findings, err := n.Store.Findings(ctx, store.FindingFilter{Priority: min, Relevance: relevance.Relevant, Limit: 5000})
	if err != nil {
		return err
	}
	var errs []string
	for _, h := range n.Hooks {
		fresh, err := n.Store.Unnotified(ctx, h.ID(), findings)
		if err != nil {
			return err
		}
		if len(fresh) == 0 {
			continue
		}
		a := Alert{Title: title(fresh), Link: n.Link}
		a.Findings = fresh
		if len(fresh) > MaxListed {
			a.Findings, a.More = fresh[:MaxListed], len(fresh)-MaxListed
		}
		if err := n.Sender.Send(ctx, h, a); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if err := n.Store.MarkNotified(ctx, h.ID(), fresh); err != nil {
			return err
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("alertes non envoyées : %s", strings.Join(errs, " ; "))
	}
	return nil
}

func title(fs []store.Finding) string {
	urgent := 0
	for _, f := range fs {
		if f.Level() == store.PriorityUrgent {
			urgent++
		}
	}
	s := "s"
	if len(fs) == 1 {
		s = ""
	}
	if urgent == len(fs) {
		return fmt.Sprintf("Argonis : %d faille%s urgente%s", len(fs), s, s)
	}
	return fmt.Sprintf("Argonis : %d faille%s à traiter, dont %d urgente%s", len(fs), s, urgent, map[bool]string{true: "s", false: ""}[urgent > 1])
}
