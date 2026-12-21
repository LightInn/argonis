// Package notify envoie les alertes : un message par analyse et par destination,
// qui résume les nouvelles failles au-dessus du seuil de priorité. Chaque faille
// n'est signalée qu'une fois par destination, sauf si sa priorité monte d'un niveau.
package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/impact"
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
	// Folder : la destination ne reçoit que les failles de ce dossier (option « dossier=nom »,
	// store.NoFolder : les cibles sans dossier) ; "" : toutes. Les événements de la flotte
	// (machine silencieuse, veille, intrusion) et tout envoi qui couvre toute la flotte ne
	// vont qu'aux destinations générales (General).
	Folder string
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
// le type est déduit de l'adresse. « dossier=nom » après une adresse la réserve aux
// failles d'un dossier.
func ParseHooks(s string) ([]Hook, error) {
	var out []Hook
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' || r == '\n' || r == '\t' }) {
		if folder, ok := strings.CutPrefix(f, optFolder); ok {
			if len(out) == 0 || folder == "" {
				return nil, fmt.Errorf("%q : attendu après une adresse, avec un nom de dossier", f)
			}
			out[len(out)-1].Folder = folder
			continue
		}
		h, err := parseHook(f)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// parseHook lit une adresse, avec son préfixe de type facultatif.
func parseHook(f string) (Hook, error) {
	h := Hook{URL: f}
	for _, k := range []string{Discord, Slack, Ntfy, JSON} {
		if rest, ok := strings.CutPrefix(f, k+":"); ok && strings.HasPrefix(rest, "http") {
			h = Hook{Kind: k, URL: rest}
		}
	}
	u, err := url.Parse(h.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Hook{}, fmt.Errorf("webhook invalide : %q (adresse http(s) attendue)", redact(f))
	}
	h.Kind = cmp.Or(h.Kind, kindOfHost(u.Host))
	return h, nil
}

// optFolder : l'option qui réserve une destination à un dossier.
const optFolder = "dossier="

// String écrit la destination comme ParseHooks la lit (« type:adresse dossier=nom »).
func (h Hook) String() string {
	s := h.Kind + ":" + h.URL
	if h.Folder != "" {
		s += " " + optFolder + h.Folder
	}
	return s
}

// kindOfHost déduit le type d'une destination de son hôte.
func kindOfHost(host string) string {
	switch {
	case strings.HasSuffix(host, "discord.com") || strings.HasSuffix(host, "discordapp.com"):
		return Discord
	case host == "hooks.slack.com":
		return Slack
	case strings.Contains(host, "ntfy"):
		return Ntfy
	}
	return JSON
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

// Item est une alerte : une faille et les projets qu'elle touche.
type Item struct {
	ID       string // identifiant de la faille (CVE, GHSA, MAL…)
	Score    float64
	Tag      impact.Tag
	Project  string // projet ou application touchés
	Summary  string
	Link     string
	Status   string // alerte, ouverte, patchée
	Priority int
	Level    string
	KEV      bool
	EPSS     float64
	Exposed  bool
	// ExposureUnsure : Exposed ne repose que sur des cibles dont l'exposition est à vérifier.
	ExposureUnsure bool
	Fixed          string
	Targets        []string
	Finding        store.Finding // le constat le plus pressant
	Gesture        string        // geste du plan d'action qui regroupe plusieurs failles, ou base ouverte (vide : une faille)
	// open : alerte d'un geste d'exposition (exposure.go), sans faille ; pressing : elle n'attend
	// pas le message du jour (base sans mot de passe).
	open, pressing bool
}

// withExposure ajoute l'exposition d'un constat : exposée si l'un l'est, à vérifier tant
// qu'aucun ne l'est sûrement.
func (i Item) withExposure(f store.Finding) Item {
	sure := (i.Exposed && !i.ExposureUnsure) || (f.Exposed && !f.ExposureUnsure)
	i.Exposed = i.Exposed || f.Exposed
	i.ExposureUnsure = i.Exposed && !sure
	return i
}

// Pressing : l'alerte n'attend pas le message du jour.
func (i Item) Pressing() bool { return i.pressing || (!i.open && Critical(i.Finding)) }

// Alert est le contenu d'un message.
type Alert struct {
	Title  string  // titre libre (message de test)
	Events []Event // événements hors failles (machine silencieuse, pré-annonce…), avant les failles
	Items  []Item
	More   int    // alertes en plus de celles listées
	Link   string // adresse du dashboard, facultative
	Test   bool
	Report string // rapport de la semaine, déjà mis en forme (son titre dans Title)
}

// Header renvoie la première ligne : ARGONIS [9.8/10] #RCE - projet. Le score est le CVSS de
// la faille ; sans CVSS (avis Debian, paquet malveillant), la priorité d'Argonis ramenée sur
// 10 (76 → 7.6), comme pour une base ouverte (exposure.go) ; « ? » si ni l'un ni l'autre.
func (i Item) Header() string {
	score := "?"
	switch {
	case i.Score > 0:
		score = strconv.FormatFloat(i.Score, 'f', 1, 64)
	case i.Priority > 0:
		score = strconv.FormatFloat(min(10, float64(i.Priority)/10), 'f', 1, 64)
	}
	return fmt.Sprintf("ARGONIS [%s/10] #%s - %s", score, i.Tag.Code, i.Project)
}

// Body renvoie les lignes suivantes : le résumé, puis le lien et le statut.
func (i Item) Body() string {
	return Short(i.Summary, summaryMax) + "\n" + i.Link + " (" + i.Status + ")"
}

// summaryMax : longueur maximale du résumé d'une alerte (deuxième ligne), en caractères.
const summaryMax = 160

// Short réduit un texte à une ligne d'au plus n caractères.
func Short(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n-1])) + "…"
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
	if h.Kind == Ntfy {
		// Une notification par faille : le titre et la priorité s'affichent séparément.
		msgs := append(a.ntfyEvents(), a.ntfy()...)
		for _, m := range msgs {
			if err := s.post(ctx, h, []byte(m.body), "text/plain; charset=utf-8", m.headers); err != nil {
				return err
			}
		}
		return nil
	}
	body, err := jsonBody(h.Kind, a, Text(a))
	if err != nil {
		return err
	}
	return s.post(ctx, h, body, "application/json", nil)
}

// discordMsg : un message Discord, sans mention de personne.
type discordMsg struct {
	Content         string `json:"content"`
	AllowedMentions struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
}

// slackMsg : un message Slack (webhook entrant).
type slackMsg struct {
	Text string `json:"text"`
}

// jsonBody : le corps JSON d'une alerte pour une destination Discord, Slack ou générique.
func jsonBody(kind string, a Alert, text string) ([]byte, error) {
	switch kind {
	case Discord:
		if len(text) > 1900 {
			text = text[:1900] + "…"
		}
		m := discordMsg{Content: text}
		m.AllowedMentions.Parse = []string{}
		return json.Marshal(m)
	case Slack:
		return json.Marshal(slackMsg{Text: text})
	}
	return json.Marshal(genericBody(a, text))
}

// webhookItem : une faille de l'alerte générique.
type webhookItem struct {
	ID       string   `json:"id"`
	Score    float64  `json:"score"`
	Tag      string   `json:"tag"`
	Project  string   `json:"project"`
	Summary  string   `json:"summary"`
	Link     string   `json:"link"`
	Status   string   `json:"status"`
	Targets  []string `json:"targets"`
	CVEs     []string `json:"cves"`
	Package  string   `json:"package"`
	Version  string   `json:"version"`
	Priority int      `json:"priority"`
	Level    string   `json:"level"`
	KEV      bool     `json:"kev"`
	EPSS     float64  `json:"epss"`
	Exposed  bool     `json:"exposed"`
	// ExposureUnsure : exposed n'est qu'une hypothèse (port publié, aucune adresse publique lue).
	ExposureUnsure bool   `json:"exposure_unsure,omitempty"`
	Fixed          string `json:"fixed"`
	Gesture        string `json:"gesture,omitempty"` // alerte d'un geste qui corrige plusieurs failles (id du plan d'action)
}

// webhookBody : l'alerte générique, pour un webhook quelconque.
type webhookBody struct {
	Source string              `json:"source"`
	Title  string              `json:"title"`
	Text   string              `json:"text"`
	Test   bool                `json:"test"`
	Report bool                `json:"report"` // rapport de la semaine (text le contient en entier)
	Alerts []webhookItem       `json:"alerts"`
	Events []map[string]string `json:"events"`
	More   int                 `json:"more"`
	Link   string              `json:"link"`
}

func genericBody(a Alert, text string) webhookBody {
	items := make([]webhookItem, 0, len(a.Items))
	for _, i := range a.Items {
		w := webhookItem{
			ID: i.ID, Score: i.Score, Tag: i.Tag.Code, Project: i.Project, Summary: i.Summary,
			Link: i.Link, Status: i.Status, Targets: i.Targets, Priority: i.Priority, Level: i.Level, KEV: i.KEV, EPSS: i.EPSS,
			Exposed: i.Exposed, ExposureUnsure: i.ExposureUnsure, Fixed: i.Fixed, Gesture: i.Gesture,
		}
		if !i.open { // une base ouverte n'a ni faille ni paquet (Finding vide)
			w.CVEs, w.Package, w.Version = i.Finding.CVEs, i.Finding.Package, i.Finding.Version
		}
		items = append(items, w)
	}
	events := make([]map[string]string, 0, len(a.Events))
	for _, e := range a.Events {
		events = append(events, map[string]string{"tag": e.Tag, "subject": e.Subject, "summary": e.Summary, "link": e.Link, "status": e.Status})
	}
	return webhookBody{
		Source: "argonis", Title: a.Title, Text: text,
		Test: a.Test, Report: a.Report != "", Alerts: items, Events: events, More: a.More, Link: a.Link,
	}
}

type ntfyMsg struct {
	body    string
	headers map[string]string
}

func (a Alert) ntfy() []ntfyMsg {
	if a.Report != "" {
		_, body, _ := strings.Cut(a.Report, "\n")
		return []ntfyMsg{{body: body, headers: map[string]string{"Title": a.Title, "Tags": "calendar", "Priority": "low", "Click": a.Link}}}
	}
	if a.Test {
		return []ntfyMsg{{body: testBody, headers: map[string]string{"Title": a.Title, "Tags": "white_check_mark", "Priority": "default", "Click": a.Link}}}
	}
	var out []ntfyMsg
	for _, i := range a.Items {
		pr := "high"
		if i.Level == store.PriorityUrgent || i.KEV {
			pr = "urgent"
		}
		out = append(out, ntfyMsg{body: i.Body(), headers: map[string]string{"Title": i.Header(), "Tags": "warning", "Priority": pr, "Click": i.Link}})
	}
	if a.More > 0 {
		out = append(out, ntfyMsg{body: fmt.Sprintf("… et %d autres alertes.", a.More), headers: map[string]string{"Title": "ARGONIS", "Click": a.Link}})
	}
	return out
}

func (s *Sender) post(ctx context.Context, h Hook, body []byte, ctype string, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", s.UA)
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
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
	if ue, ok := errors.AsType[*url.Error](err); ok {
		return ue.Err
	}
	return err
}

// DisplayName nomme la cible : « projet / application » pour Coolify, sinon le nom brut.
func DisplayName(f store.Finding) string {
	name := f.TargetName
	if f.CoolifyName != "" {
		name = f.CoolifyName
		if f.CoolifyProject != "" {
			name = f.CoolifyProject + " / " + name
		}
	}
	return name
}

const testBody = "Les alertes Argonis arrivent bien ici."

// Text met l'alerte en forme : un bloc de trois lignes par faille, séparés par une ligne vide.
//
//	ARGONIS [9.8/10] #RCE - projet
//	résumé court de la faille
//	https://dashboard/vulns/CVE-… (ouverte)
func Text(a Alert) string {
	if a.Report != "" {
		return a.Report
	}
	if a.Test {
		t := a.Title
		if t == "" {
			t = "ARGONIS [test] #TEST - alertes"
		}
		s := t + "\n" + testBody
		if a.Link != "" {
			s += "\n" + a.Link + " (ok)"
		}
		return s
	}
	blocks := make([]string, 0, len(a.Events)+len(a.Items)+1)
	for _, e := range a.Events {
		blocks = append(blocks, e.Header()+"\n"+e.Body())
	}
	for _, i := range a.Items {
		blocks = append(blocks, i.Header()+"\n"+i.Body())
	}
	if a.More > 0 {
		blocks = append(blocks, fmt.Sprintf("… et %d autres alertes.", a.More))
	}
	return strings.Join(blocks, "\n\n")
}

// MaxListed est le nombre d'alertes détaillées dans un message.
const MaxListed = 10

// Notifier envoie les nouvelles failles au-dessus du seuil.
type Notifier struct {
	Store  *store.Store
	Sender *Sender
	Hooks  []Hook
	Min    string           // niveau minimal (store.PriorityUrgent par défaut)
	Link   string           // adresse du dashboard
	Patch  bool             // signaler les correctifs devenus disponibles (voir WatchPatches)
	Now    func() time.Time // horloge (time.Now par défaut), réglable pour les tests
}

// planOf : les gestes du plan d'un dossier, calculés une fois par tour.
func (n *Notifier) planOf(ctx context.Context, plans map[string]gestures, folder string) (gestures, error) {
	if g, ok := plans[folder]; ok {
		return g, nil
	}
	g, err := n.gestures(folderCtx(ctx, folder))
	if err == nil {
		plans[folder] = g
	}
	return g, err
}

// inFolder : les constats des cibles d'un dossier ("" : tous), sur une copie.
func inFolder(fs []store.Finding, folder string) []store.Finding {
	if folder == "" {
		return fs
	}
	return slices.DeleteFunc(slices.Clone(fs), func(f store.Finding) bool { return !store.InFolder(f.Folder, folder) })
}

// folderCtx restreint les lectures au dossier d'une destination ("" : toute la flotte) : un
// geste n'y nomme que les cibles du dossier.
func folderCtx(ctx context.Context, folder string) context.Context {
	if folder == "" {
		return ctx
	}
	return store.WithFolder(ctx, folder)
}

// General : les destinations qui ne sont réservées à aucun dossier, seules à recevoir ce
// qui concerne toute la flotte.
func (n *Notifier) General() []Hook {
	var out []Hook
	for _, h := range n.Hooks {
		if h.Folder == "" {
			out = append(out, h)
		}
	}
	return out
}

// LinkFor renvoie l'adresse de la fiche : celle du dashboard si elle est connue, sinon osv.dev.
func LinkFor(dashboard, id string) string {
	if dashboard != "" {
		return strings.TrimRight(dashboard, "/") + "/vulns/" + url.PathEscape(id)
	}
	return "https://osv.dev/vulnerability/" + url.PathEscape(id)
}

// Items regroupe les constats par faille : une alerte par faille, avec tous les projets touchés.
func (n *Notifier) Items(ctx context.Context, fresh []store.Finding) []Item {
	var out []Item
	idx := map[string]int{}
	for _, f := range fresh {
		k, ok := idx[f.VulnID]
		if !ok {
			it := Item{
				ID: f.VulnID, Score: f.Score, Summary: f.Summary, Status: impact.Status(f.CVEs, f.Fixed),
				Priority: f.Priority, Level: f.Level(), KEV: f.KEV, EPSS: f.EPSS, Fixed: f.Fixed,
				Link: LinkFor(n.Link, f.VulnID), Finding: f,
			}
			details := ""
			if v, err := n.Store.GetVuln(ctx, store.WholeFleet, f.VulnID); err == nil {
				details = v.Details
				if it.Summary == "" {
					it.Summary = v.Summary
				}
			}
			it.Tag = impact.Classify(f.VulnID, f.Summary, details)
			idx[f.VulnID] = len(out)
			out = append(out, it)
			k = len(out) - 1
		}
		name := DisplayName(f)
		if !slices.Contains(out[k].Targets, name) {
			out[k].Targets = append(out[k].Targets, name)
		}
		out[k] = out[k].withExposure(f)
	}
	for i := range out {
		out[i].Project = projects(out[i].Targets)
	}
	return out
}

// projects résume les cibles : « a », « a, b » ou « a, b +3 ».
func projects(ts []string) string {
	if len(ts) <= 2 {
		return strings.Join(ts, ", ")
	}
	return strings.Join(ts[:2], ", ") + fmt.Sprintf(" +%d", len(ts)-2)
}

// Actionable : il y a quelque chose à faire MAINTENANT. La faille est exploitée en vrai, ou
// la cible est joignable de l'extérieur, et un correctif est publié (ou, faute de correctif,
// elle est exploitée sur une cible joignable : réduire l'exposition en attendant). Une faille
// grave mais ni exploitée ni exposée peut attendre la maintenance : le dashboard la montre,
// aucun message ne part. Dès que l'une des deux conditions se réalise, elle alerte.
func Actionable(f store.Finding) bool {
	return (f.Fixed != "" && (f.KEV || f.Exposed)) || (f.KEV && f.Exposed)
}

// Critical : on ne peut pas faire attendre. Exploitée en vrai ET exposée : elle passe même si
// un message est déjà parti aujourd'hui.
func Critical(f store.Finding) bool { return f.KEV && f.Exposed }

// DigestEvery sépare deux messages d'une même destination, sauf pour Critical : le reste est
// regroupé dans le message suivant, rien n'est perdu.
const DigestEvery = 24 * time.Hour

func (n *Notifier) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

// sendTo envoie à une destination les failles qu'elle n'a pas encore reçues. Une erreur
// d'envoi (sent) n'arrête pas les autres destinations ; une erreur de la base, si.
//
// Les bases ouvertes sur Internet (exposure.go) alertent par leur geste, sans faille : leurs
// constats nouveaux sont annoncés avec lui, pas à part.
func (n *Notifier) sendTo(ctx context.Context, h Hook, findings []store.Finding, g gestures) (sent, err error) {
	fresh, err := n.Store.Unnotified(ctx, h.ID(), findings)
	if err != nil {
		return nil, err
	}
	known, err := n.Store.GesturesNotified(ctx, h.ID())
	if err != nil {
		return nil, err
	}
	open := g.exposures(known)
	if len(fresh) == 0 && len(open) == 0 {
		return nil, nil
	}
	fresh, quiet := g.absorb(fresh, known)
	if len(fresh) == 0 && len(open) == 0 {
		return nil, n.Store.MarkNotified(ctx, h.ID(), quiet) // geste déjà annoncé : rien de nouveau à faire
	}
	if held, err := n.held(ctx, h, fresh, open); held || err != nil {
		return nil, err // retenu : il partira, avec les autres, dans le prochain message
	}
	items := n.withExposures(ctx, open, fresh, g)
	a := Alert{Items: items, Link: n.Link}
	if len(items) > MaxListed {
		a.Items, a.More = items[:MaxListed], len(items)-MaxListed
	}
	if err := n.Sender.Send(ctx, h, a); err != nil {
		return err, nil
	}
	if err := n.Store.MarkNotified(ctx, h.ID(), append(fresh, quiet...)); err != nil {
		return nil, err
	}
	announced := g.announced(fresh)
	for _, x := range open {
		announced[x.ID] = rankUrgent
	}
	return nil, n.Store.MarkGestures(ctx, h.ID(), announced)
}

// held : le message attend le prochain (un est déjà parti dans la journée), sauf s'il porte
// une alerte qui ne peut pas attendre.
func (n *Notifier) held(ctx context.Context, h Hook, fresh []store.Finding, open []*store.Action) (bool, error) {
	if slices.ContainsFunc(fresh, Critical) || slices.ContainsFunc(open, pressingExposure) {
		return false, nil
	}
	last, ok, err := n.Store.LastNotified(ctx, h.ID())
	return ok && n.now().Sub(last) < DigestEvery, err
}

// Run envoie, pour chaque destination, les failles pas encore signalées sur lesquelles on
// peut agir.
func (n *Notifier) Run(ctx context.Context) error {
	if len(n.Hooks) == 0 {
		return nil
	}
	findings, err := n.Store.Findings(ctx, store.FindingFilter{Priority: cmp.Or(n.Min, store.PriorityUrgent), Relevance: relevance.Relevant, Limit: 5000})
	if err != nil {
		return err
	}
	findings = slices.DeleteFunc(findings, func(f store.Finding) bool { return !Actionable(f) })
	plans := map[string]gestures{} // les gestes du plan, par dossier ("" : toute la flotte)
	var errs []string
	for _, h := range n.Hooks {
		g, err := n.planOf(ctx, plans, h.Folder)
		if err != nil {
			return err
		}
		sent, err := n.sendTo(ctx, h, inFolder(findings, h.Folder), g)
		if err != nil {
			return err
		}
		if err := n.Store.ForgetGestures(ctx, h.ID(), g.keep(n.now())); err != nil {
			return err
		}
		if sent != nil {
			errs = append(errs, sent.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("alertes non envoyées : %s", strings.Join(errs, " ; "))
	}
	return nil
}
