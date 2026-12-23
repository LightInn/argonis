package web

import (
	"context"
	"errors"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/LightInn/argonis/internal/store"
)

// Dossiers : un filtre global (?dossier=) qui suit la navigation, et le regroupement de la
// page Projets. Le filtre est gardé dans un cookie : les liens du dock restent les mêmes et
// l'Aperçu, À faire et Failles montrent le même dossier jusqu'à « tout voir ».

const (
	cookieFolder = "argonis_dossier"
	paramFolder  = "dossier"
	cookieLabel  = "argonis_etiquette"
	paramLabel   = "etiquette"
	maxFolderLen = 200
)

// scope : le dossier et l'étiquette auxquels une page est restreinte ("" : aucun), lus par le
// layout.
type scope struct {
	Folder     string
	Clear      string // la même adresse sans le dossier, les autres filtres gardés
	Label      string
	ClearLabel string // la même adresse sans l'étiquette
	ClearAll   string // sans dossier ni étiquette
	// MissingFolder, MissingLabel : aucune cible dans ce dossier, ou avec cette étiquette
	// (renommés, vidés, vieux lien) : la page le dit au lieu de passer pour une base vide.
	MissingFolder, MissingLabel bool
}

// missingKey marque une requête restreinte à un dossier qui n'a aucune cible.
type missingKey struct{}

// folderScope : voir folderOf.
func (s scope) folderScope() scope { return s }

// folderOf renvoie la restriction d'une page restreinte à un dossier ou une étiquette (nil
// sinon).
func folderOf(d any) *scope {
	if f, ok := d.(interface{ folderScope() scope }); ok {
		if s := f.folderScope(); s.Folder != "" || s.Label != "" {
			return &s
		}
	}
	return nil
}

// folderLabel : le nom d'un dossier tel qu'il s'affiche.
func folderLabel(f string) string {
	if f == store.NoFolder {
		return "sans dossier"
	}
	return f
}

// scopeOf : le dossier et l'étiquette de la requête (voir scoped).
func scopeOf(r *http.Request) scope {
	s := scope{Folder: store.FolderScope(r.Context()), Label: store.LabelScope(r.Context())}
	without := func(param string) string {
		q := r.URL.Query()
		q.Set(param, "") // vide : l'oublie (et son cookie)
		q.Del(paramOffset)
		return r.URL.Path + "?" + q.Encode()
	}
	missing, _ := r.Context().Value(missingKey{}).(missingScope)
	s.MissingFolder, s.MissingLabel = missing.folder, missing.label
	if s.Folder != "" {
		s.Clear = without(paramFolder)
	}
	if s.Label != "" {
		s.ClearLabel = without(paramLabel)
	}
	q := r.URL.Query()
	q.Set(paramFolder, "")
	q.Set(paramLabel, "")
	q.Del(paramOffset)
	s.ClearAll = r.URL.Path + "?" + q.Encode()
	return s
}

// missingScope : ce qui, du dossier et de l'étiquette demandés, n'a aucune cible.
type missingScope struct{ folder, label bool }

// scoped restreint une page au dossier et à l'étiquette demandés : ?dossier=x (?etiquette=x)
// le choisit et le garde dans un cookie, ?dossier= l'oublie, sinon le cookie décide. Un
// dossier ou une étiquette sans aucune cible (renommés, vidés, vieux lien) n'est pas gardé :
// la page le dit, et le cookie s'efface, la page suivante montre tout.
func (s *Server) scoped(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var miss missingScope
		if locked := sessionFolder(ctx); locked != "" {
			ctx = store.WithFolder(ctx, locked) // une session limitée à un dossier n'en change pas
		} else if folder := s.remember(w, r, paramFolder, cookieFolder, &miss.folder); folder != "" {
			ctx = store.WithFolder(ctx, folder)
		}
		if label := s.remember(w, r, paramLabel, cookieLabel, &miss.label); label != "" {
			ctx = store.WithLabel(ctx, label)
		}
		if miss.folder || miss.label {
			ctx = context.WithValue(ctx, missingKey{}, miss)
		}
		h(w, r.WithContext(ctx))
	}
}

// isHTTPS dit si le navigateur parle en HTTPS : directement, ou à un proxy inverse qui le dit
// (X-Forwarded-Proto, Forwarded). Un cookie Secure posé en HTTP simple (dashboard ouvert par
// http://<ip>:8484) serait refusé par le navigateur. Les cookies des filtres ne sont pas des
// secrets : croire l'en-tête sans vérifier le proxy ne coûte au pire que le filtre.
func isHTTPS(r *http.Request) bool {
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), schemeHTTPS) {
		return true
	}
	for f := range strings.SplitSeq(strings.Split(r.Header.Get("Forwarded"), ",")[0], ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && strings.EqualFold(k, "proto") {
			return strings.EqualFold(strings.Trim(v, `"`), schemeHTTPS)
		}
	}
	return false
}

// fleetWide : une page qui montre toute la flotte, même quand un dossier ou une étiquette est
// mémorisé (Historique, Intrusions) ; le layout le dit, pour qu'aucun chiffre ne passe pour
// celui du dossier.
type fleetWide struct {
	Ignored string // « le dossier x ne s'applique »… ("" : rien de mémorisé)
}

func (f fleetWide) fleetWideScope() string { return f.Ignored }

// fleetWideOf renvoie ce qu'une page ignore des filtres mémorisés ("" : rien).
func fleetWideOf(d any) string {
	if f, ok := d.(interface{ fleetWideScope() string }); ok {
		return f.fleetWideScope()
	}
	return ""
}

// remembered : le dossier et l'étiquette des cookies qu'une page de toute la flotte ignore,
// sans ceux qui n'ont plus aucune cible (leur cookie s'efface à la prochaine page filtrée).
func (s *Server) remembered(r *http.Request) fleetWide {
	var parts []string
	if f := cookieValue(r, cookieFolder); f != "" && s.inUse(r.Context(), f, "") {
		parts = append(parts, "le dossier "+folderLabel(f))
	}
	if l := cookieValue(r, cookieLabel); l != "" && s.inUse(r.Context(), "", l) {
		parts = append(parts, "l'étiquette "+l)
	}
	switch len(parts) {
	case 0:
		return fleetWide{}
	case 1:
		return fleetWide{Ignored: parts[0] + " ne s'applique"}
	}
	return fleetWide{Ignored: strings.Join(parts, " et ") + " ne s'appliquent"}
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	v, _ := url.QueryUnescape(c.Value)
	return strings.TrimSpace(v)
}

// remember : la valeur d'un filtre global, de l'adresse (gardée dans le cookie) ou du cookie.
// Une valeur sans aucune cible n'est pas gardée : *missing le dit, et le cookie s'efface.
func (s *Server) remember(w http.ResponseWriter, r *http.Request, param, cookie string, missing *bool) string {
	val, asked := cookieValue(r, cookie), false
	if v, ok := r.URL.Query()[param]; ok {
		val, asked = strings.TrimSpace(v[0]), true
		if len(val) > maxFolderLen {
			val = ""
		}
	}
	if val != "" {
		if param == paramFolder {
			*missing = !s.inUse(r.Context(), val, "")
		} else {
			*missing = !s.inUse(r.Context(), "", val)
		}
	}
	if asked || *missing {
		c := &http.Cookie{Name: cookie, Value: url.QueryEscape(val), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isHTTPS(r)} //nolint:gosec // G124 : Secure seulement en HTTPS, sinon le navigateur refuse le cookie (dashboard en http://<ip>) ; il ne porte qu'un nom
		if val == "" || *missing {
			c.Value, c.MaxAge = "", -1
		}
		http.SetCookie(w, c)
	}
	return val
}

// inUse : une cible au moins est dans ce dossier, ou porte cette étiquette. Dans le doute (base
// illisible), oui : la page dira l'erreur elle-même.
func (s *Server) inUse(ctx context.Context, folder, label string) bool {
	ok, err := s.Store.HasScope(ctx, folder, label)
	if err != nil {
		slog.Error("lecture des dossiers", "erreur", err)
		return true
	}
	return ok
}

// folderGroup : un dossier de la page Projets, avec ses groupes.
type folderGroup struct {
	Name    string // "" : sans dossier
	Groups  []projectGroup
	Targets int
	Gestes  int // gestes utiles qui touchent au moins une cible du dossier
	Urgent  int // dont urgents
}

// folderGroups range les cibles par dossier (par ordre alphabétique, « sans dossier » en
// dernier), puis par groupe dans chaque dossier. Sans aucun dossier : nil, la page reste
// comme avant.
func folderGroups(ts []store.TargetSummary, actions []store.Action) []folderGroup {
	if !anyFolder(ts) {
		return nil // sans copier les cibles
	}
	by := map[string][]store.TargetSummary{}
	var names []string
	for _, t := range ts {
		if _, ok := by[t.Folder]; !ok {
			names = append(names, t.Folder)
		}
		by[t.Folder] = append(by[t.Folder], t)
	}
	if len(names) == 1 && names[0] == "" {
		return nil
	}
	slices.SortFunc(names, compareFolders)
	out := make([]folderGroup, len(names))
	for i, n := range names {
		out[i] = folderGroup{Name: n, Targets: len(by[n]), Groups: projectGroups(groupTargets(by[n]), actions)}
		out[i].count(by[n], actions)
	}
	// Comme les groupes : d'abord les dossiers où il y a un geste urgent, puis ceux où il y a
	// un geste à faire ; l'ordre alphabétique départage.
	slices.SortStableFunc(out, func(a, b folderGroup) int { return needRank(a.Urgent, a.Gestes) - needRank(b.Urgent, b.Gestes) })
	return out
}

// anyFolder : au moins une cible est rangée dans un dossier.
func anyFolder(ts []store.TargetSummary) bool {
	for i := range ts {
		if ts[i].Folder != "" {
			return true
		}
	}
	return false
}

// count compte les gestes utiles qui touchent au moins une cible du dossier.
func (fg *folderGroup) count(ts []store.TargetSummary, actions []store.Action) {
	in := make(map[string]bool, len(ts))
	for _, t := range ts {
		in[t.ID] = true
	}
	for _, a := range actions {
		if a.Relevant > 0 && slices.ContainsFunc(a.Targets, func(t store.ActionTarget) bool { return in[t.ID] }) {
			fg.Gestes++
			if a.Urgent {
				fg.Urgent++
			}
		}
	}
}

// compareFolders : par ordre alphabétique, « sans dossier » en dernier.
func compareFolders(a, b string) int {
	switch {
	case a == "":
		return 1
	case b == "":
		return -1
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

// placement : ce qu'on a choisi à la main pour toutes les cibles d'un groupe (pour
// pré-remplir son formulaire) ; vide si elles diffèrent.
type placement struct {
	Folder, Labels string
	IDs            []string
	Show           bool // le pli du groupe est montré (voir showPlacement)
}

func placementOf(ts []store.TargetSummary) placement {
	p := placement{}
	for i, t := range ts {
		p.IDs = append(p.IDs, t.ID)
		if i == 0 {
			p.Folder, p.Labels = t.OwnFolder, t.OwnLabels
			continue
		}
		if t.OwnFolder != p.Folder {
			p.Folder = ""
		}
		if t.OwnLabels != p.Labels {
			p.Labels = ""
		}
	}
	return p
}

// place range à la main les cibles d'un groupe : un dossier (vide : celui des règles) et
// des étiquettes en plus de celles des règles.
func (s *Server) place(w http.ResponseWriter, r *http.Request) {
	if !guard(w, r) {
		return
	}
	ov, err := s.Store.Overview(r.Context())
	if err != nil {
		s.fail(w, err)
		return
	}
	want := r.PostForm["id"]
	if g := r.PostForm.Get("group"); g != "" { // entrée unique de la page : un groupe par son nom
		for _, tg := range groupTargets(ov.Targets) {
			if tg.Title == g {
				want = append(want, placementOf(tg.Targets).IDs...)
			}
		}
	}
	var ids []string
	for _, t := range ov.Targets {
		if slices.Contains(want, t.ID) {
			ids = append(ids, t.ID)
		}
	}
	if len(ids) == 0 {
		http.Error(w, "aucune cible connue", http.StatusBadRequest)
		return
	}
	if err := s.Store.SetPlacement(r.Context(), ids, r.PostForm.Get("folder"), r.PostForm.Get("labels")); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			placeRefused(w, err)
			return
		}
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}

// placeRefused dit, à côté du bouton « Ranger », pourquoi le rangement est refusé : une étiquette
// mal écrite, laquelle, et la valeur sans doute voulue.
func placeRefused(w http.ResponseWriter, err error) {
	msg := "Nom de dossier ou étiquettes invalides."
	if err.Error() != store.ErrInvalid.Error() {
		msg = strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+" : ")
		r := []rune(msg)
		msg = string(unicode.ToUpper(r[0])) + string(r[1:]) + "."
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html.EscapeString(msg)))
}
