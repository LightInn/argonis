package web

import (
	"fmt"
	"net/url"
	"strings"
)

// Réglages › Connecteurs : une section par connecteur, repliée sous une ligne qui dit son état,
// une seule ouverte à la fois. Sur un téléphone, l'onglet tient en un écran ; on ouvre ce qu'on
// vient régler.

// connState : l'état d'un connecteur, dit sur la ligne de sa section repliée.
type connState struct {
	On   bool   // configuré (sinon la ligne est grise)
	Text string // « 3 dépôts », « non configuré »…
}

// connectorsView : l'état des quatre sections de l'onglet.
type connectorsView struct {
	Repos, Sources, Platform, Watch connState // Platform : Coolify
}

// Conn : l'état de chaque section de Réglages › Connecteurs.
func (d settingsData) Conn() connectorsView {
	return connectorsView{Repos: d.connRepos(), Sources: d.connSources(), Platform: d.connCoolify(), Watch: d.connWatch()}
}

// isSet : le champ a une valeur (un secret compris, dont la valeur n'est pas lue ici).
func (d settingsData) isSet(key string) bool {
	for _, c := range d.Fields {
		if c.Key == key {
			return c.Set
		}
	}
	return false
}

// lines : le nombre d'éléments d'une liste (une ligne par élément).
func lines(v string) int {
	n := 0
	for _, l := range strings.Split(v, "\n") {
		if strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}

func (d settingsData) connRepos() connState {
	token := d.isSet("connectors.github_token") || d.isSet("connectors.forge_token")
	n := lines(d.value(keyRepos))
	switch {
	case n > 0 && !d.ConnTest.Pending && !d.ConnTest.At.IsZero() && !d.ConnTest.OK:
		return connState{On: true, Text: count(n, "dépôt", "dépôts") + ", dernier test en échec"}
	case n > 0:
		return connState{On: true, Text: count(n, "dépôt", "dépôts")}
	case token:
		return connState{Text: "jeton enregistré, aucun dépôt coché"}
	}
	return connState{Text: "non configuré"}
}

// sourceKeys : les sources de sécurité de l'onglet, interrupteurs.
var sourceKeys = []string{"connectors.kev", "connectors.epss", "connectors.nvd", "connectors.eol", "connectors.debian", "connectors.ubuntu"}

func (d settingsData) connSources() connState {
	on := 0
	for _, k := range sourceKeys {
		if d.value(k) == "true" {
			on++
		}
	}
	st := connState{On: on > 0, Text: fmt.Sprintf("%d sur %d actives", on, len(sourceKeys))}
	var failed []string
	for _, name := range []string{paramKEV, feedEPSS} {
		if f, ok := d.Feeds[name]; ok && f.Error != "" {
			failed = append(failed, strings.ToUpper(name))
		}
	}
	if len(failed) > 0 {
		st.Text += ", " + strings.Join(failed, " et ") + " en échec"
	}
	return st
}

func (d settingsData) connCoolify() connState {
	v := d.value("connectors.coolify_url")
	if v == "" {
		return connState{Text: "non configuré"}
	}
	host := v
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		host = u.Host
	}
	st := connState{On: true, Text: host}
	if d.value("connectors.coolify_deploy") == "true" {
		st.Text += ", redéploiement permis"
	}
	return st
}

func (d settingsData) connWatch() connState {
	if n := lines(d.value("watch.feeds")); n > 0 {
		return connState{On: true, Text: count(n, "flux", "flux")}
	}
	return connState{Text: "aucun flux"}
}
