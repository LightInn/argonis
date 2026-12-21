package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/forge"
	"github.com/LightInn/argonis/internal/github"
	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/settings"
	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/update"
)

// sectionAccess : l'onglet de la connexion (passkeys) ; sectionMachines : celui des
// machines et des appareils.
const (
	sectionAccess   = "acces"
	sectionMachines = "cluster"
)

// section est un onglet de la page Paramètres.
type section struct{ ID, Label, Help string }

// labelMachines : le nom de l'onglet des machines, repris par les alertes et la page Projets.
const labelMachines = "Machines"

var sections = []section{
	{settings.GroupAlerts, "Alertes", "Où Argonis vous prévient, et à partir de quelle gravité."},
	{sectionMachines, labelMachines, "Les serveurs surveillés et les appareils qui consultent Argonis."},
	{settings.GroupFleet, "Dossiers", "Ranger la flotte : des règles qui mettent chaque cible dans un dossier et lui posent des étiquettes."},
	{sectionAccess, "Accès", "Qui ouvre le dashboard : passkeys et session."},
	{settings.GroupConnectors, "Connecteurs", "Coolify, GitHub et les sources de failles."},
	{settings.GroupScan, "Analyses", "À quelle fréquence Argonis inventorie et contrôle les machines."},
	{settings.GroupDisplay, "Apparence", "L'allure du dashboard."},
	{settings.GroupUpdates, "Version d'Argonis", "Version installée, mises à jour d'Argonis lui-même et sauvegarde des réglages."},
}

type settingsData struct {
	Tab      string
	Version  string
	Section  string
	Sections []section
	Panel    section
	Fields   []fieldView
	Message  string // enregistrement réussi
	Error    string
	Removed  string // machine supprimée à l'instant (onglet Machines)
	Test     settings.TestResult
	Report   settings.TestResult // rapport de la semaine demandé
	ConnTest store.ConnectorTest
	PRSync   settings.PRSync
	// Redeploys : le journal des redéploiements demandés dans Coolify (onglet Connecteurs).
	Redeploys []store.Redeploy
	Impacts   []impact.Tag

	// Cluster
	Nodes   []store.Node
	Join    JoinInfo
	Devices devicesData
	Now     time.Time

	// Connecteurs : ce qu'Argonis propose à cocher plutôt qu'à taper
	Catalog store.RepoCatalog          // dépôts lisibles avec le jeton (lus par le collecteur)
	Repos   []settings.RepoChoice      // les mêmes, face à la liste enregistrée
	Decls   []store.DeclChoice         // rattachements dépôt → cible qu'Argonis ne sait pas trancher
	Images  []settings.ImageSuggestion // préfixes d'images vus, pas encore comptés comme les vôtres
	// les organisations du jeton, à suivre entières (dépôts créés ensuite compris)
	RepoGroups []settings.RepoGroupChoice
	// Accès
	Passkeys passkeysData
	// Dossiers : ce que désigne chaque règle enregistrée (clé : réglage, NUL, ligne)
	Previews map[string]rulePreviewText
	Unfiled  store.Unfiled // ce qui reste sans dossier, sous les règles
	// Alertes : les dossiers auxquels réserver une destination (menu « Pour »)
	HookFolders []store.Folder

	// Connecteurs et mises à jour
	Feeds        map[string]store.Feed
	Update       updateData
	NoSelfUpdate bool
	Changelog    []update.Note
}

func sectionOf(id string) section {
	if id == "machines" { // lien des alertes « machine muette » déjà envoyées
		id = sectionMachines
	}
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
	d.Fields = s.panelFields(cur, sec.ID)
	switch sec.ID {
	case settings.GroupAlerts:
		d.Test = settings.LastTest(ctx, s.Store)
		d.Report = settings.LastReport(ctx, s.Store)
		d.HookFolders, err = s.Store.Folders(ctx, store.ScopeOf(ctx))
	case settings.GroupConnectors:
		err = s.connectorsData(ctx, &d)
	case settings.GroupScan:
		var seen []store.SeenImage
		if seen, err = s.Store.SeenImages(ctx); err == nil {
			d.Images = settings.ImageSuggestions(seen, d.value(keyOwnImages))
		}
	case settings.GroupFleet:
		err = s.fleetData(ctx, &d)
	case sectionMachines:
		if d.Nodes, err = s.Store.Nodes(ctx, store.ScopeOf(ctx)); err == nil {
			d.Devices, err = s.devicesData(r)
		}
	case sectionAccess:
		d.Passkeys, err = s.passkeysData(r)
	case settings.GroupUpdates:
		if d.Update, err = s.updateData(r); err == nil {
			d.Changelog = settings.Changelog(ctx, s.Store)
		}
	}
	return d, err
}

// panelFields : les champs de l'onglet group, tels que les montre cet endroit. Un
// interrupteur sans effet ne s'affiche pas : hors d'une installation qui se met à jour
// elle-même (pod, ARGONIS_SELF_UPDATE=false), le collecteur n'installe rien. Les aides
// (« dans /etc/argonis/collector.env ») se disent pour l'endroit où tourne Argonis.
func (s *Server) panelFields(cur []settings.Current, group string) []fieldView {
	var out []fieldView
	for _, c := range cur {
		if c.Group == group && (c.Key != settings.KeyAutoUpdate || !s.NoSelfUpdate) {
			c.Help = s.Place.Say(c.Help)
			out = append(out, fieldView{Current: c})
		}
	}
	return out
}

// fleetData remplit l'onglet Dossiers : ce que fait chaque règle, et ce qui reste sans dossier.
func (s *Server) fleetData(ctx context.Context, d *settingsData) error {
	var err error
	if d.Previews, err = s.rulePreviews(ctx, d.Fields); err != nil {
		return err
	}
	if d.Unfiled, err = s.Store.UnfiledTargets(ctx, d.value(settings.KeyFolders), unfiledShown); err != nil {
		return err
	}
	if d.Unfiled.Filed == 0 && d.value(settings.KeyFolders) == "" {
		d.Unfiled = store.Unfiled{} // ni règle ni dossier : tout est sans dossier, rien à relever
	}
	return nil
}

// connectorsData remplit l'onglet Connecteurs : tests, PR, dépôts, flux, journal des
// redéploiements dans Coolify.
func (s *Server) connectorsData(ctx context.Context, d *settingsData) error {
	d.ConnTest = settings.LastConnectorTest(ctx, s.Store)
	d.PRSync = settings.LastPRSync(ctx, s.Store)
	d.Catalog = s.Store.RepoCatalog(ctx)
	d.Repos = settings.RepoChoices(d.value(keyRepos), d.Catalog)
	d.RepoGroups = settings.RepoGroups(d.value(keyRepos), d.Catalog)
	var err error
	if d.Decls, err = s.Store.DeclChoices(ctx); err != nil {
		return err
	}
	if d.Feeds, err = s.Store.Feeds(ctx); err != nil {
		return err
	}
	d.Redeploys, err = s.Store.Redeploys(ctx, redeployJournal)
	return err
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

// settingsInvalid renvoie le panneau avec toutes les saisies refusées, chacune sous son champ
// et gardée telle quelle (sauf un secret, jamais réaffiché).
func (s *Server) settingsInvalid(w http.ResponseWriter, r *http.Request, id string, errs, typed map[string]string) {
	d, err := s.settingsData(r, id)
	if err != nil {
		s.fail(w, err)
		return
	}
	for i, f := range d.Fields {
		e, bad := errs[f.Key]
		if !bad {
			continue
		}
		d.Fields[i].Error = e
		if f.Kind != settings.Secret {
			d.Fields[i].Value = typed[f.Key]
		}
	}
	d.Error = "Rien n'est enregistré : 1 réglage à corriger."
	if len(errs) > 1 {
		d.Error = fmt.Sprintf("Rien n'est enregistré : %d réglages à corriger.", len(errs))
	}
	s.render(w, pageSettings, "settingspanel", d)
}

// HasHooks dit si une destination d'alerte existe (sinon, pas de message d'essai possible).
func (d settingsData) HasHooks() bool { return settings.HasHooks(d.current()) }

// HasReportHook dit si le rapport de la semaine a une destination : la sienne ou celles des alertes.
func (d settingsData) HasReportHook() bool { return settings.HasReportHook(d.current()) }

func (d settingsData) current() []settings.Current {
	out := make([]settings.Current, len(d.Fields))
	for i, f := range d.Fields {
		out[i] = f.Current
	}
	return out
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
	if errs := settings.FieldErrors(ch); len(errs) > 0 {
		s.settingsInvalid(w, r, group, errs, ch.Set)
		return
	}
	if _, err := settings.Save(r.Context(), s.Store, s.Fallback, ch); err != nil {
		s.settingsPanel(w, r, group, "", err)
		return
	}
	s.forgetSober()
	if tokenSaved(ch) {
		// essai immédiat : la liste des dépôts du jeton se lit dès que le collecteur l'a reçu
		if err := s.Store.RequestRepoCatalog(r.Context()); err == nil {
			s.settingsPanel(w, r, group, "Jeton enregistré : Argonis lit vos dépôts avec lui, la liste apparaît ci-dessous dans quelques secondes.", nil)
			return
		}
	}
	if group == settings.GroupDisplay {
		// l'apparence se lit sur toute la page, pas seulement dans le panneau
		w.Header().Set("HX-Refresh", "true")
	}
	s.settingsPanel(w, r, group, "Réglages enregistrés. Le collecteur les applique dans les 10 secondes, sans redémarrage.", nil)
}

// tokenSaved : un jeton en lecture vient d'être collé (la liste de ses dépôts est à lire tout
// de suite). Un changement de forge seule est vu par le collecteur, qui relit alors la liste.
func tokenSaved(ch settings.Change) bool {
	for _, k := range []string{"connectors.github_token", "connectors.forge_token"} {
		if _, ok := ch.Set[k]; ok {
			return true
		}
	}
	return false
}

// GitHubTokenLink : la création du jeton GitHub en lecture, pré-remplie.
func (settingsData) GitHubTokenLink() string { return github.ReadTokenLink }

// Forge : l'autre forge réglée (type vide : aucune), pour sa carte et son lien de création de jeton.
func (d settingsData) Forge() forgeView {
	v := forgeView{Kind: d.value("connectors.forge"), URL: d.value("connectors.forge_url")}
	if v.Kind == "aucune" {
		v.Kind = ""
	}
	if v.Kind != "" && v.URL != "" {
		c := forge.Client{Kind: v.Kind, Base: v.URL}
		v.Name, v.Link = c.Name(), c.TokenLink()
	}
	return v
}

// forgeView : la carte de l'autre forge.
type forgeView struct {
	Kind, URL  string
	Name, Link string // vides tant que le type et l'adresse manquent
}

// Prefilled : la forge pré-remplit le jeton (nom et droits) depuis le lien.
func (f forgeView) Prefilled() bool { return f.Kind == forge.GitLab }

// subForm est un sous-ensemble des champs d'un onglet, enregistré par son propre formulaire.
type subForm struct {
	Section string
	Fields  []fieldView
}

// fieldView est un champ de l'onglet, avec l'erreur de la dernière saisie refusée.
type fieldView struct {
	settings.Current

	Error string
}

// changed : les champs du formulaire modifiés ici (enregistrés en base), que « revenir à la
// valeur d'origine » oublie ensemble ; les listes ont leur propre « Retirer ».
func changed(fields []fieldView) []string {
	var keys []string
	for _, f := range fields {
		if f.Source == sourceSetting && f.Kind != settings.List {
			keys = append(keys, f.Key)
		}
	}
	return keys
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

// Without : les champs de l'onglet, sauf ceux nommés (une liste qui a son propre circuit, un
// réglage obsolète qui ne fait plus rien : l'API le garde, l'écran non).
func (d settingsData) Without(keys ...string) subForm {
	out := subForm{Section: d.Section}
	for _, c := range d.Fields {
		if !slices.Contains(keys, c.Key) {
			out.Fields = append(out.Fields, c)
		}
	}
	return out
}

// Listes de l'onglet qui ont une aide à la saisie.
const (
	keyRepos     = "connectors.repos"
	keyRepoMap   = "connectors.repo_map"
	keyOwnImages = "origin.own_images"
)

// value : la valeur effective d'un champ de l'onglet.
func (d settingsData) value(key string) string {
	for _, c := range d.Fields {
		if c.Key == key {
			return c.Value
		}
	}
	return ""
}

// Polling : le panneau se recharge tant qu'une demande attend le collecteur.
func (d settingsData) Polling() bool {
	return d.Test.Pending || d.ConnTest.Pending || d.Catalog.Pending || d.Report.Pending
}

// listView est une liste (dépôts, règles, flux…) présentée élément par élément.
type listView struct {
	settings.Current

	Items       []listItem
	Removable   bool   // enregistrée ici : on peut en retirer un élément ; sinon elle vient de l'environnement du serveur
	Placeholder string // un exemple tiré de ce qu'Argonis a vu, à défaut celui du champ
	// Picked : les dépôts déjà cochés dans la liste du jeton ; ils n'y sont pas redits, la liste
	// ne garde que les autres (autre forge, organisation entière, dossier local).
	Picked int
}

// statusPending : une vérification ou une demande attend le collecteur.
const statusPending = "pending"

// sourceSetting : la valeur d'un réglage vient de la base (et non de l'environnement).
const sourceSetting = "réglage"

// statusInfo : un renseignement sur l'élément (ce qu'une règle désigne), ni bon ni mauvais.
const statusInfo = "info"

// listItem est un élément de liste et, pour un dépôt, le résultat de sa dernière vérification.
type listItem struct {
	Index  int // position dans la liste enregistrée (« Retirer » la donne, même si des éléments sont masqués)
	Text   string
	Status string // ok, bad, pending (vérification en cours) ou "" (pas encore vérifié)
	Msg    string
	Warn   string // une règle : ses motifs qui ne désignent rien, et le voisin probable
}

// List présente un champ de type liste de l'onglet.
func (d settingsData) List(key string) listView {
	for _, c := range d.Fields {
		if c.Key == key {
			v := listView{Current: c.Current, Removable: c.Source == sourceSetting, Placeholder: cmp.Or(d.example(key), c.Example), Items: d.items(c.Current)}
			if key == keyRepos && len(d.Repos) > 0 {
				v.otherRepos(d.Catalog)
			}
			return v
		}
	}
	return listView{}
}

// otherRepos retire de la liste des dépôts ceux qui ont leur case dans la liste du jeton.
func (v *listView) otherRepos(cat store.RepoCatalog) {
	kept := v.Items[:0]
	for _, it := range v.Items {
		if settings.InCatalog(it.Text, cat) {
			v.Picked++
			continue
		}
		kept = append(kept, it)
	}
	v.Items = kept
	if v.Picked == 0 { // rien de coché : la liste reste celle des dépôts, un dépôt du jeton en exemple
		return
	}
	v.Placeholder = v.Example // un dépôt du jeton se coche plus haut : l'exemple du champ
	v.Label = "Autres dépôts"
	v.Help = "Hors de la liste du jeton : nom=adresse@branche (autre forge), nom=/chemin (dossier local) ou une organisation entière, github:organisation/*, gitlab:groupe/* ou forgejo:organisation/* (tous ses dépôts, ceux créés ensuite compris)."
}

// items découpe une liste en éléments ; un dépôt porte le résultat de sa dernière vérification.
func (d settingsData) items(c settings.Current) []listItem {
	checked := map[string]store.ConnectorRepo{}
	if c.Key == keyRepos {
		for _, r := range d.ConnTest.Repos {
			checked[r.Name] = r
		}
	}
	var out []listItem
	for _, l := range strings.Split(c.Value, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		it := listItem{Index: len(out), Text: l}
		if p, ok := d.Previews[c.Key+"\x00"+l]; ok {
			it.Status, it.Msg, it.Warn = statusInfo, p.Msg, p.Warn
		}
		name, _, _ := strings.Cut(l, "=")
		r, ok := checked[name]
		switch {
		case c.Key == keyRepos && d.ConnTest.Pending:
			it.Status, it.Msg = statusPending, "vérification…"
		case ok:
			it.Status, it.Msg = "bad", r.Message
			if r.OK {
				it.Status = "ok"
			}
		}
		out = append(out, it)
	}
	return out
}

// example : un exemple réel pour la saisie d'une liste (un dépôt du jeton, une règle à trancher,
// un préfixe d'image vu), ou "".
func (d settingsData) example(key string) string {
	switch key {
	case keyRepos:
		for _, r := range d.Repos {
			if !r.Checked && r.Group == "" {
				return r.FullName
			}
		}
	case keyRepoMap:
		for _, c := range d.Decls {
			if len(c.Options) > 0 {
				return settings.RepoMapRule(c.Files[0].Repo, c.Files[0].File, c.Options[0].Glob)
			}
		}
	case keyOwnImages:
		if len(d.Images) > 0 {
			return d.Images[0].Pattern
		}
	}
	return ""
}

// listAction ajoute un élément à une liste, en retire un, enregistre une sélection cochée, ou
// vérifie une saisie (hors destinations d'alerte, qui ont leur circuit).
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
	ctx := r.Context()
	if s.listQuery(w, r, f) {
		return
	}
	ch, done, err := s.listChange(r, f)
	switch {
	case errors.Is(err, errBadRequest):
		http.Error(w, "position invalide", http.StatusBadRequest)
		return
	case errors.Is(err, errNotFound):
		http.NotFound(w, r)
		return
	case err != nil:
		s.settingsPanel(w, r, f.Group, "", err)
		return
	case done != "" && len(ch.Set)+len(ch.Clear)+len(ch.Append)+len(ch.Drop) == 0:
		s.settingsPanel(w, r, f.Group, done, nil) // rien à enregistrer
		return
	}
	if _, err := settings.Save(ctx, s.Store, s.Fallback, ch); err != nil {
		s.settingsPanel(w, r, f.Group, "", err)
		return
	}
	if err := s.afterListSave(ctx, f); err != nil {
		s.fail(w, err)
		return
	}
	s.settingsPanel(w, r, f.Group, done, nil)
}

// afterListSave : ce qu'une liste enregistrée déclenche aussitôt.
func (s *Server) afterListSave(ctx context.Context, f settings.Field) error {
	switch {
	case f.Group == settings.GroupFleet:
		return s.publishFleetRules(ctx, f.Key) // les règles valent dès la page suivante
	case f.Key == keyRepos:
		// Chaque dépôt est vérifié avec le jeton dès que le collecteur a relu la liste.
		return settings.RequestConnectorTest(ctx, s.Store)
	}
	return nil
}

// listQuery traite les actions qui n'enregistrent rien : vérifier une saisie, relire les dépôts
// du jeton. Elle dit si elle a répondu.
func (s *Server) listQuery(w http.ResponseWriter, r *http.Request, f settings.Field) bool {
	switch r.PathValue("action") {
	case "check":
		lc := checkInput(f, r.PostForm.Get("value"))
		if lc.OK && f.Group == settings.GroupFleet {
			p, err := s.typedRulePreview(r.Context(), f.Key, r.PostForm.Get("value"))
			if err != nil {
				s.fail(w, err)
				return true
			}
			lc.Msg, lc.Warn = "format correct ; "+p.Msg, p.Warn
		}
		s.render(w, pageSettings, "listcheck", lc)
	case "catalog":
		if err := s.Store.RequestRepoCatalog(r.Context()); err != nil {
			s.fail(w, err)
		} else {
			s.settingsPanel(w, r, f.Group, "", nil)
		}
	default:
		return false
	}
	return true
}

// msgPicked : une sélection cochée a été enregistrée.
const msgPicked = "Sélection enregistrée."

var (
	errBadRequest = errors.New("requête invalide")
	errNotFound   = errors.New("action inconnue")
)

// listChange traduit une action sur une liste en modification, avec le message à montrer.
// Une modification vide avec un message : rien à enregistrer.
func (s *Server) listChange(r *http.Request, f settings.Field) (ch settings.Change, done string, err error) {
	switch r.PathValue("action") {
	case "add":
		v := strings.TrimSpace(r.PostForm.Get("value"))
		if v == "" {
			return ch, "", inputError("Saisissez une valeur à ajouter.")
		}
		done = "Élément ajouté."
		if f.Key == keyRepos {
			done = "Dépôt ajouté : vérification avec le jeton en cours."
		}
		return settings.Change{Append: map[string]string{f.Key: v}}, done, nil
	case "pick":
		return s.picked(r, f)
	case "drop":
		i, err := strconv.Atoi(r.PostForm.Get("index"))
		if err != nil || i < 0 {
			return ch, "", errBadRequest
		}
		return settings.Change{Drop: map[string][]int{f.Key: {i}}}, "Élément retiré.", nil
	}
	return ch, "", errNotFound
}

// picked traduit une sélection cochée (dépôts du jeton, préfixes d'images, rattachements choisis)
// en modification.
func (s *Server) picked(r *http.Request, f settings.Field) (settings.Change, string, error) {
	switch f.Key {
	case keyRepos:
		return s.pickedRepos(r)
	case keyOwnImages, keyRepoMap:
		var add []string
		for _, v := range r.PostForm[f.Key] {
			if v = strings.TrimSpace(v); v != "" {
				add = append(add, v)
			}
		}
		if len(add) == 0 {
			return settings.Change{}, "Rien à enregistrer : aucune case cochée ni cible choisie.", nil
		}
		return settings.Change{Append: map[string]string{f.Key: strings.Join(add, "\n")}}, msgPicked, nil
	}
	return settings.Change{}, "", errNotFound
}

// pickedRepos : la liste des dépôts après une sélection parmi ceux du jeton.
func (s *Server) pickedRepos(r *http.Request) (settings.Change, string, error) {
	cur, _, err := settings.Snapshot(r.Context(), s.Store, s.Fallback)
	if err != nil {
		return settings.Change{}, "", err
	}
	var old string
	for _, c := range cur {
		if c.Key == keyRepos {
			old = c.Value
		}
	}
	next := settings.PickRepos(old, s.Store.RepoCatalog(r.Context()), r.PostForm["repo"])
	switch {
	case next == strings.Join(strings.Fields(old), "\n"):
		return settings.Change{}, "Rien à enregistrer : la sélection n'a pas changé.", nil
	case next == "":
		return settings.Change{Clear: []string{keyRepos}}, msgPicked, nil
	}
	return settings.Change{Set: map[string]string{keyRepos: next}}, msgPicked, nil
}

// listCheck est le verdict sur une saisie en cours, montré sous le champ.
type listCheck struct {
	OK   bool
	Msg  string
	Warn string // ce qui ne va pas dans une saisie pourtant valide (un motif mort)
}

// checkInput valide une saisie avant son ajout, et montre ce qui sera enregistré s'il diffère.
func checkInput(f settings.Field, v string) listCheck {
	v = strings.TrimSpace(v)
	if v == "" {
		return listCheck{}
	}
	nv, err := settings.Validate(f, v)
	switch {
	case err != nil:
		return listCheck{Msg: err.Error()}
	case nv != v:
		return listCheck{OK: true, Msg: "sera enregistré : " + strings.ReplaceAll(nv, "\n", " · ")}
	}
	return listCheck{OK: true, Msg: "format correct"}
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
		u, err := hookWithFolder(r.PostForm.Get("url"), r.PostForm.Get("folder"))
		if err != nil {
			s.settingsPanel(w, r, settings.GroupAlerts, "", err)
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
		s.testAlert(w, r)
	case "report":
		s.sendReport(w, r)
	default:
		http.NotFound(w, r)
	}
}

// hookWithFolder : l'adresse saisie, réservée au dossier choisi dans le menu « Pour » ("" : tout
// le parc, store.NoFolder : les cibles sans dossier). Le menu l'emporte sur un « dossier=nom »
// tapé après l'adresse (l'ancienne façon, toujours lue).
func hookWithFolder(u, folder string) (string, error) {
	u, folder = strings.TrimSpace(u), strings.TrimSpace(folder)
	switch {
	case u == "":
		return "", inputError("Collez l'adresse de la destination.")
	case folder == "":
		return u, nil
	case !hookFolderOK(folder):
		return "", inputError("Ce dossier ne peut pas recevoir de destination : son nom contient une espace, une virgule ou un signe égal. Renommez-le dans les règles.")
	}
	return u + " dossier=" + folder, nil
}

// hookFolderOK : le nom d'un dossier s'écrit-il après une adresse (« dossier=nom », sans
// séparateur) ?
func hookFolderOK(folder string) bool {
	return folder != "" && len(folder) <= 200 && !strings.ContainsAny(folder, " ,=;\t\n")
}

// testAlert demande un message d'essai, s'il y a au moins une destination.
func (s *Server) testAlert(w http.ResponseWriter, r *http.Request) {
	d, err := s.settingsData(r, settings.GroupAlerts)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !d.HasHooks() {
		s.settingsPanel(w, r, settings.GroupAlerts, "", inputError("Aucune destination : ajoutez-en une d'abord."))
		return
	}
	if err := settings.RequestTest(r.Context(), s.Store); err != nil {
		s.fail(w, err)
		return
	}
	s.settingsPanel(w, r, settings.GroupAlerts, "Message d'essai demandé : le collecteur l'envoie sous 10 secondes.", nil)
}

// sendReport demande au collecteur d'envoyer le rapport de la semaine tout de suite.
func (s *Server) sendReport(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	d, err := s.settingsData(r, settings.GroupAlerts)
	if err != nil {
		s.fail(w, err)
		return
	}
	if !d.HasReportHook() {
		s.settingsPanel(w, r, settings.GroupAlerts, "", inputError("Aucune destination : ajoutez-en une d'abord."))
		return
	}
	if err := settings.RequestReport(r.Context(), s.Store); err != nil {
		s.fail(w, err)
		return
	}
	s.settingsPanel(w, r, settings.GroupAlerts, "Rapport demandé : le collecteur l'envoie sous 10 secondes.", nil)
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

// unfiledShown : cibles sans dossier nommées sous les règles ; les suivantes sont comptées.
const unfiledShown = 8

// rulePreviewShown : cibles nommées dans l'aperçu d'une règle ; les suivantes sont comptées.
const rulePreviewShown = 4

// rulePreviews : ce que fait chaque règle de dossier et d'étiquette enregistrée, à sa place.
func (s *Server) rulePreviews(ctx context.Context, fields []fieldView) (map[string]rulePreviewText, error) {
	out := map[string]rulePreviewText{}
	for _, f := range fields {
		if f.Kind != settings.List {
			continue
		}
		lines := listLines(f.Value)
		for i, l := range lines {
			p, err := s.rulePreview(ctx, f.Key, lines, i)
			if err != nil {
				return nil, err
			}
			out[f.Key+"\x00"+l] = p
		}
	}
	return out, nil
}

// typedRulePreview : l'aperçu d'une règle saisie, comme elle s'ajoutera, en fin de liste.
func (s *Server) typedRulePreview(ctx context.Context, key, line string) (rulePreviewText, error) {
	cur, _, err := settings.Snapshot(ctx, s.Store, s.Fallback)
	if err != nil {
		return rulePreviewText{}, err
	}
	var lines []string
	for _, c := range cur {
		if c.Key == key {
			lines = listLines(c.Value)
		}
	}
	lines = append(lines, strings.TrimSpace(line))
	return s.rulePreview(ctx, key, lines, len(lines)-1)
}

// listLines : les éléments d'une liste, sans les lignes vides.
func listLines(v string) []string {
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// fieldNames : ce sur quoi porte un motif, dit comme on le lit sur Projets.
var fieldNames = map[string]string{
	"project":   "le projet Coolify, compose ou Kubernetes",
	"node":      "la machine",
	"namespace": "l'espace de noms Kubernetes",
	"cluster":   "le cluster Kubernetes",
	"image":     "l'image",
	"name":      "le nom d'application Coolify ou de conteneur",
	"":          "l'identifiant, le nom ou la machine",
}

// rulePreviewText : l'aperçu d'une règle, et l'avertissement de ses motifs morts.
type rulePreviewText struct{ Msg, Warn string }

// rulePreview dit en une phrase ce que la règle i de lines fait aujourd'hui : les cibles qu'elle
// range (dossier) ou marque (étiquette), nommées comme sur Projets, celles qu'elle désigne mais
// qu'une règle plus haute ou un choix à la main range ailleurs, et ce sur quoi portent ses motifs.
// Warn relève chaque motif qui ne désigne rien, avec le voisin qui désignerait des cibles.
func (s *Server) rulePreview(ctx context.Context, key string, lines []string, i int) (rulePreviewText, error) {
	labels := key == settings.KeyLabels
	p, err := s.Store.PreviewRule(ctx, lines, i, labels, rulePreviewShown)
	if err != nil {
		return rulePreviewText{}, err
	}
	verb := "range"
	if labels {
		verb = "marque"
	}
	var b strings.Builder
	switch {
	case p.Designated == 0:
		b.WriteString("ne désigne aucune cible pour l'instant")
	case p.Placed == 0:
		fmt.Fprintf(&b, "%s 0 cible : %s qu'elle désigne %s", verb, countPhrase(p.Designated, "la seule", "les %d"), elsewherePhrase(p.Elsewhere, p.Designated))
	default:
		fmt.Fprintf(&b, "%s %d %s : %s", verb, p.Placed, plural(p.Placed, "cible", "cibles"), strings.Join(p.Names, ", "))
		if p.Placed > len(p.Names) {
			fmt.Fprintf(&b, " et %d de plus", p.Placed-len(p.Names))
		}
		if n := p.Designated - p.Placed; n > 0 {
			fmt.Fprintf(&b, " ; %s qu'elle désigne %s", countPhrase(n, "une autre", "%d autres"), elsewherePhrase(p.Elsewhere, n))
		}
	}
	var on []string
	for _, f := range p.Fields {
		on = append(on, fieldNames[f])
	}
	fmt.Fprintf(&b, " (%s sur %s)", plural(len(p.Fields), "motif", "motifs"), strings.Join(on, ", "))
	if len(p.Unknown) > 0 && p.Designated == 0 {
		fmt.Fprintf(&b, " ; « %s: » n'est pas un champ (project, node, namespace, cluster, image, name)", p.Unknown[0])
	}
	return rulePreviewText{Msg: b.String(), Warn: deadWarning(p.Dead)}, nil
}

// deadWarning : « facturation : ne désigne rien. Vouliez-vous project:facturation (3 cibles) ? »,
// une phrase par motif mort.
func deadWarning(dead []store.DeadPattern) string {
	out := make([]string, 0, len(dead))
	for _, d := range dead {
		w := d.Pattern + " : ne désigne rien."
		if d.Suggest != "" {
			w += fmt.Sprintf(" Vouliez-vous %s (%d %s) ?", d.Suggest, d.Suggested, plural(d.Suggested, "cible", "cibles"))
		}
		out = append(out, w)
	}
	return strings.Join(out, " ")
}

// countPhrase : « la seule » ou « les 3 », « une autre » ou « 2 autres ».
func countPhrase(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return fmt.Sprintf(many, n)
}

// elsewherePhrase : où sont déjà rangées n cibles désignées.
func elsewherePhrase(es []store.RuleElsewhere, n int) string {
	by := make([]string, 0, len(es))
	for _, e := range es {
		where := "par " + e.Folder
		if e.ByHand {
			where = "à la main dans " + e.Folder
		}
		if len(es) > 1 {
			where += fmt.Sprintf(" (%d)", e.N)
		}
		by = append(by, where)
	}
	return plural(n, "est déjà rangée ", "sont déjà rangées ") + strings.Join(by, ", ")
}
