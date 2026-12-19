// Package feeds lit les flux RSS et Atom de la veille : bulletins d'éditeurs, listes de
// diffusion publiées en flux (oss-security…), blogs de sécurité. Ils annoncent souvent une
// faille avant qu'OSV ne connaisse les versions touchées : ce sont les pré-annonces.
package feeds

import (
	"context"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Item est une entrée de flux. Le texte vient de l'extérieur : il n'est jamais interprété.
type Item struct {
	ID        string // guid, id Atom, ou lien
	Title     string
	Link      string
	Summary   string // texte brut, sans balises, tronqué
	Published time.Time
}

// Client télécharge les flux.
type Client struct {
	HTTP *http.Client
	UA   string
}

// New renvoie un client.
func New(version string) *Client {
	return &Client{HTTP: &http.Client{Timeout: 30 * time.Second}, UA: "argonis/" + version}
}

// Fetch lit un flux.
func (c *Client) Fetch(ctx context.Context, url string) ([]Item, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UA)
	req.Header.Set("Accept", "application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.5")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", res.StatusCode)
	}
	return Parse(io.LimitReader(res.Body, 8<<20))
}

type doc struct {
	XMLName xml.Name
	// RSS 2.0
	Channel struct {
		Items []struct {
			Title       string `xml:"title"`
			Link        string `xml:"link"`
			GUID        string `xml:"guid"`
			Description string `xml:"description"`
			Encoded     string `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
			PubDate     string `xml:"pubDate"`
			Date        string `xml:"http://purl.org/dc/elements/1.1/ date"`
		} `xml:"item"`
	} `xml:"channel"`
	// Atom
	Entries []struct {
		Title     string        `xml:"title"`
		ID        string        `xml:"id"`
		Links     []atomLinkTag `xml:"link"`
		Summary   string        `xml:"summary"`
		Content   string        `xml:"content"`
		Updated   string        `xml:"updated"`
		Published string        `xml:"published"`
	} `xml:"entry"`
}

// Parse lit un document RSS 2.0 ou Atom.
func Parse(r io.Reader) ([]Item, error) {
	var d doc
	dec := xml.NewDecoder(r)
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("flux illisible : %w", err)
	}
	out := make([]Item, 0, len(d.Channel.Items)+len(d.Entries))
	for _, it := range d.Channel.Items {
		out = append(out, item(it.GUID, it.Title, strings.TrimSpace(it.Link), or(it.Description, it.Encoded), or(it.PubDate, it.Date)))
	}
	for _, e := range d.Entries {
		out = append(out, item(e.ID, e.Title, atomLink(e.Links), or(e.Summary, e.Content), or(e.Published, e.Updated)))
	}
	return out, nil
}

// or renvoie a, ou b si a est vide.
func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

// atomLinkTag est une balise <link> d'une entrée Atom.
type atomLinkTag struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

// atomLink est le lien principal d'une entrée Atom (sans rel ou rel="alternate").
func atomLink(links []atomLinkTag) string {
	for _, l := range links {
		if l.Rel == "" || l.Rel == "alternate" {
			return l.Href
		}
	}
	return ""
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

// Text retire les balises HTML et les blancs en trop.
func Text(s string) string {
	s = html.UnescapeString(tagRe.ReplaceAllString(s, " "))
	return strings.Join(strings.Fields(s), " ")
}

func item(id, title, link, body, date string) Item {
	it := Item{ID: strings.TrimSpace(id), Title: clip(Text(title), 300), Link: link, Summary: clip(Text(body), 1000), Published: parseDate(date)}
	if it.ID == "" {
		it.ID = it.Link
	}
	if it.ID == "" {
		it.ID = it.Title
	}
	return it
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 { // ne pas couper un caractère UTF-8
		cut--
	}
	return s[:cut] + "…"
}

func parseDate(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, time.RFC1123Z, time.RFC1123, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2006-01-02T15:04:05Z0700", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

var wordRe = regexp.MustCompile(`[a-z0-9][a-z0-9._+-]*[a-z0-9]`)

// common sont des noms de paquets trop courants dans la langue pour signer une annonce.
var common = map[string]bool{
	"core": true, "util": true, "utils": true, "base": true, "test": true, "http": true, "https": true, "server": true, "client": true,
	"data": true, "file": true, "files": true, "time": true, "json": true, "path": true, "user": true, "users": true, "update": true,
	"linux": true, "debian": true, "ubuntu": true, "alpine": true, "kernel": true, "security": true, "version": true, "release": true,
	"remote": true, "local": true, "code": true, "access": true, "issue": true, "patch": true, "fixed": true, "affected": true,
	"vulnerability": true, "attack": true, "attacker": true, "denial": true, "service": true, "memory": true, "buffer": true,
	"overflow": true, "injection": true, "request": true, "debug": true, "error": true, "type": true, "types": true, "common": true,
	"config": true, "login": true, "proxy": true, "cache": true, "image": true, "images": true, "docker": true, "shell": true,
}

// Match renvoie les noms de l'inventaire cités dans le titre ou le résumé d'une annonce.
// names : noms de paquets et d'images, en minuscules. Les noms de moins de 4 caractères
// et les mots trop courants sont ignorés : ils produiraient surtout du bruit.
func Match(it Item, names map[string]bool) []string {
	text := strings.ToLower(it.Title + " " + it.Summary)
	seen := map[string]bool{}
	var out []string
	for _, w := range wordRe.FindAllString(text, -1) {
		for _, cand := range []string{w, strings.TrimSuffix(w, ".js"), strings.TrimPrefix(w, "lib")} {
			if len(cand) < 4 || common[cand] || seen[cand] || !names[cand] {
				continue
			}
			seen[cand] = true
			out = append(out, cand)
		}
	}
	return out
}
