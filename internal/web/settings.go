package web

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// section est un onglet de la page Paramètres.
type section struct{ ID, Label, Help string }

// labelMachines : le nom de l'onglet des machines, repris par les alertes et la page Projets.
const labelMachines = "Machines"

var sections = []section{
	{settings.GroupAlerts, "Alertes", "Où Argonis vous prévient, et à partir de quelle gravité."},
	{"cluster", labelMachines, "Les serveurs surveillés et les appareils qui consultent Argonis."},
	{settings.GroupConnectors, "Connecteurs", "Coolify, GitHub et les sources de failles."},
	{settings.GroupScan, "Analyses", "À quelle fréquence Argonis inventorie et contrôle les machines."},
	{settings.GroupDisplay, "Apparence", "L'allure du dashboard."},
	{settings.GroupUpdates, "Version d'Argonis", "Version installée et mises à jour d'Argonis lui-même."},
}

type settingsData struct {
	Tab      string
	Version  string
	Section  string
	Sections []section
	Panel    section
	Fields   []settings.Current
	Message  string // enregistrement réussi
	Error    string
	Test     settings.TestResult
	ConnTest store.ConnectorTest
	PRSync   settings.PRSync
	Impacts  []impact.Tag

	// Cluster
	Nodes   []store.Node
	Join    JoinInfo
	Devices devicesData
	Now     time.Time

	// Connecteurs et mises à jour
	Feeds        map[string]store.Feed
	Update       updateData
	NoSelfUpdate bool
	Changelog    []update.Note
}

func sectionOf(id string) section {
	for _, s := range sections {
		if s.ID == id {
			return s
		}
	}
	return sections[0]
}

func (s *Server) settingsData(r *http.Request, id string) (settingsData, error) {
	ctx := r.Context()
	sec := sectionOf(id)
	d := settingsData{Tab: pageSettings, Version: s.Version, Section: sec.ID, Sections: sections, Panel: sec, Now: time.Now(), Join: s.Join, NoSelfUpdate: s.NoSelfUpdate, Impacts: impact.All}
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return d, err
	}
	for _, c := range cur {
		if c.Group == sec.ID {
			d.Fields = append(d.Fields, c)
		}
	}
	switch sec.ID {
	case settings.GroupAlerts:
		d.Test = settings.LastTest(ctx, s.Store)
	case settings.GroupConnectors:
		d.ConnTest = settings.LastConnectorTest(ctx, s.Store)
		d.PRSync = settings.LastPRSync(ctx, s.Store)
		d.Feeds, err = s.Store.Feeds(ctx)
	case "cluster":
		if d.Nodes, err = s.Store.Nodes(ctx); err == nil {
			d.Devices, err = s.devicesData(r)
		}
	case settings.GroupUpdates:
		if d.Update, err = s.updateData(r); err == nil {
			d.Changelog = settings.Changelog(ctx, s.Store)
		}
	}
	return d, err
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	d, err := s.settingsData(r, r.URL.Query().Get("tab"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.render(w, pageSettings, "layout", d)
}

// settingsPanel renvoie le panneau d'un onglet avec le résultat de l'action (htmx).
func (s *Server) settingsPanel(w http.ResponseWriter, r *http.Request, id, msg string, actionErr error) {
	d, err := s.settingsData(r, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	d.Message = msg
	if actionErr != nil {
		d.Error = actionErr.Error()
	}
	s.render(w, pageSettings, "settingspanel", d)
}

// guard n'accepte que les requêtes htmx : un autre site ne peut pas en fabriquer.
func guard(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("HX-Request") != "true" {
		http.Error(w, "requête refusée", http.StatusForbidden)
		return false
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "formulaire illisible", http.StatusBadRequest)
		return false
	}
	return true
}

// saveSettings enregistre les champs d'un onglet.
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	group := r.PostForm.Get("group")
	cur, _, err := settings.Snapshot(r.Context(), s.Store, s.Fallback)
	if err != nil {
		s.fail(w, err)
		return
	}
	ch := settings.FromForm(cur, r.PostForm, group)
	if len(ch.Set) == 0 && len(ch.Clear) == 0 {
		s.settingsPanel(w, r, group, "Rien à enregistrer : aucun réglage n'a changé.", nil)
		return
	}
	if _, err := settings.Save(r.Context(), s.Store, s.Fallback, ch); err != nil {
		s.settingsPanel(w, r, group, "", err)
		return
	}
	s.forgetSober()
	if group == settings.GroupDisplay {
		// l'apparence se lit sur toute la page, pas seulement dans le panneau
		w.Header().Set("HX-Refresh", "true")
	}
	s.settingsPanel(w, r, group, "Réglages enregistrés. Le collecteur les applique dans les 10 secondes, sans redémarrage.", nil)
}

// subForm est un sous-ensemble des champs d'un onglet, enregistré par son propre formulaire.
type subForm struct {
	Section string
	Fields  []settings.Current
}

// Pick extrait quelques champs scalaires de l'onglet, dans l'ordre demandé.
func (d settingsData) Pick(keys ...string) subForm {
	out := subForm{Section: d.Section}
	for _, k := range keys {
		for _, c := range d.Fields {
			if c.Key == k {
				out.Fields = append(out.Fields, c)
			}
		}
	}
	return out
}

// listView est une liste (dépôts, règles, flux…) présentée élément par élément.
type listView struct {
	settings.Current

	Items     []string
	Removable bool // enregistrée ici : on peut en retirer un élément ; sinon elle vient de l'environnement du serveur
}

// List présente un champ de type liste de l'onglet.
func (d settingsData) List(key string) listView {
	for _, c := range d.Fields {
		if c.Key == key {
			v := listView{Current: c, Removable: c.Source == "réglage"}
			for _, l := range strings.Split(c.Value, "\n") {
				if l = strings.TrimSpace(l); l != "" {
					v.Items = append(v.Items, l)
				}
			}
			return v
		}
	}
	return listView{}
}

// listAction ajoute un élément à une liste, ou en retire un (hors destinations d'alerte, qui ont leur circuit).
func (s *Server) listAction(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	key := r.PostForm.Get("key")
	f, ok := settings.Lookup(key)
	if !ok || f.Kind != settings.List || f.Secret {
		http.Error(w, "liste inconnue", http.StatusBadRequest)
		return
	}
	var ch settings.Change
	var done string
	switch r.PathValue("action") {
	case "add":
		v := strings.TrimSpace(r.PostForm.Get("value"))
		if v == "" {
			s.settingsPanel(w, r, f.Group, "", inputError("Saisissez une valeur à ajouter."))
			return
		}
		ch.Append = map[string]string{key: v}
		done = "Élément ajouté."
		if key == "connectors.repos" {
			done = "Dépôt ajouté. « Tester le connecteur » vérifie l'accès et compte les PR de Renovate."
		}
	case "drop":
		i, err := strconv.Atoi(r.PostForm.Get("index"))
		if err != nil || i < 0 {
			http.Error(w, "position invalide", http.StatusBadRequest)
			return
		}
		ch.Drop = map[string][]int{key: {i}}
		done = "Élément retiré."
	default:
		http.NotFound(w, r)
		return
	}
	if _, err := settings.Save(r.Context(), s.Store, s.Fallback, ch); err != nil {
		s.settingsPanel(w, r, f.Group, "", err)
		return
	}
	s.settingsPanel(w, r, f.Group, done, nil)
}

// webhookAction ajoute ou retire une destination d'alerte, ou demande un message d'essai.
func (s *Server) webhookAction(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	ctx := r.Context()
	const key = "alerts.webhooks"
	switch r.PathValue("action") {
	case "add":
		u := r.PostForm.Get("url")
		if u == "" {
			s.settingsPanel(w, r, settings.GroupAlerts, "", inputError("Collez l'adresse de la destination."))
			return
		}
		if _, err := settings.Save(ctx, s.Store, s.Fallback, settings.Change{Append: map[string]string{key: u}}); err != nil {
			s.settingsPanel(w, r, settings.GroupAlerts, "", err)
			return
		}
		s.settingsPanel(w, r, settings.GroupAlerts, "Destination ajoutée. Envoyez un message d'essai pour la vérifier.", nil)
	case "drop":
		i, err := strconv.Atoi(r.PostForm.Get("index"))
		if err != nil || i < 0 {
			http.Error(w, "position invalide", http.StatusBadRequest)
			return
		}
		if _, err := settings.Save(ctx, s.Store, s.Fallback, settings.Change{Drop: map[string][]int{key: {i}}}); err != nil {
			s.settingsPanel(w, r, settings.GroupAlerts, "", err)
			return
		}
		s.settingsPanel(w, r, settings.GroupAlerts, "Destination retirée.", nil)
	case "test":
		if err := settings.RequestTest(ctx, s.Store); err != nil {
			s.fail(w, err)
			return
		}
		s.settingsPanel(w, r, settings.GroupAlerts, "Message d'essai demandé : le collecteur l'envoie sous 10 secondes.", nil)
	default:
		http.NotFound(w, r)
	}
}

// connectorTest demande au collecteur de tester les dépôts connectés.
func (s *Server) connectorTest(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	if err := settings.RequestConnectorTest(r.Context(), s.Store); err != nil {
		s.fail(w, err)
		return
	}
	s.settingsPanel(w, r, settings.GroupConnectors, "Test du connecteur demandé : le collecteur le lance sous 10 secondes.", nil)
}

// inputError est une saisie refusée, montrée telle quelle.
type inputError string

func (e inputError) Error() string { return string(e) }
