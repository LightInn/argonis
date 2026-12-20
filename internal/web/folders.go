package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/LightInn/argonis/internal/store"
)

// Dossiers : un filtre global (?dossier=) qui suit la navigation, et le regroupement de la
// page Projets. Le filtre est gardé dans un cookie : les liens du dock restent les mêmes et
// l'Aperçu, À faire et Failles montrent le même dossier jusqu'à « tout voir ».

const (
	cookieFolder = "argonis_dossier"
	paramFolder  = "dossier"
	maxFolderLen = 200
)

// scope : le dossier auquel une page est restreinte ("" : aucun), lu par le layout.
type scope struct {
	Folder  string
	Clear   string // la même adresse sans le dossier, les autres filtres gardés
	Missing bool   // aucune cible dans ce dossier (renommé, vidé, vieux lien) : la page le dit
}

// missingKey marque une requête restreinte à un dossier qui n'a aucune cible.
type missingKey struct{}

// folderScope : voir folderOf.
func (s scope) folderScope() scope { return s }

// folderOf renvoie le dossier d'une page restreinte à un dossier (nil sinon).
func folderOf(d any) *scope {
	if f, ok := d.(interface{ folderScope() scope }); ok {
		if s := f.folderScope(); s.Folder != "" {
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

// scopeOf : le dossier de la requête (voir scoped).
func scopeOf(r *http.Request) scope {
	f := store.FolderScope(r.Context())
	if f == "" {
		return scope{}
	}
	q := r.URL.Query()
	q.Set(paramFolder, "") // vide : oublie le dossier (et son cookie)
	q.Del("offset")
	missing, _ := r.Context().Value(missingKey{}).(bool)
	return scope{Folder: f, Clear: r.URL.Path + "?" + q.Encode(), Missing: missing}
}

// scoped restreint une page au dossier demandé : ?dossier=x le choisit (et le garde dans
// un cookie), ?dossier= l'oublie, sinon le cookie décide. Un dossier sans aucune cible
// (renommé, vidé, vieux lien) n'est pas gardé : la page dit qu'il est vide, et le cookie
// s'efface, la page suivante montre tout.
func (s *Server) scoped(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		folder, asked := requestedFolder(r)
		missing := folder != "" && !s.hasFolder(r.Context(), folder)
		if asked || missing {
			c := &http.Cookie{Name: cookieFolder, Value: url.QueryEscape(folder), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isHTTPS(r)} //nolint:gosec // G124 : Secure seulement en HTTPS, sinon le navigateur refuse le cookie (dashboard en http://<ip>) ; il ne porte qu'un nom de dossier
			if folder == "" || missing {
				c.Value, c.MaxAge = "", -1
			}
			http.SetCookie(w, c)
		}
		if folder != "" {
			ctx := store.WithFolder(r.Context(), folder)
			if missing {
				ctx = context.WithValue(ctx, missingKey{}, true)
			}
			r = r.WithContext(ctx)
		}
		h(w, r)
	}
}

// isHTTPS dit si le navigateur parle en HTTPS : directement, ou à un proxy inverse qui le dit
// (X-Forwarded-Proto, Forwarded). Un cookie Secure posé en HTTP simple (dashboard ouvert par
// http://<ip>:8484) serait refusé par le navigateur. Le cookie du dossier n'est pas un
// secret : croire l'en-tête sans vérifier le proxy ne coûte au pire que le filtre.
func isHTTPS(r *http.Request) bool {
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]), "https") {
		return true
	}
	for f := range strings.SplitSeq(strings.Split(r.Header.Get("Forwarded"), ",")[0], ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(f), "="); ok && strings.EqualFold(k, "proto") {
			return strings.EqualFold(strings.Trim(v, `"`), "https")
		}
	}
	return false
}

// fleetWide : une page qui montre toute la flotte, même quand un dossier est mémorisé
// (Historique, Intrusions) ; le layout le dit, pour qu'aucun chiffre ne passe pour celui du
// dossier.
type fleetWide struct {
	Remembered string // le dossier mémorisé ("" : aucun)
}

func (f fleetWide) fleetWideFolder() string { return f.Remembered }

// fleetWideOf renvoie le dossier mémorisé qu'une page ignore ("" : aucun, ou page restreinte).
func fleetWideOf(d any) string {
	if f, ok := d.(interface{ fleetWideFolder() string }); ok {
		return f.fleetWideFolder()
	}
	return ""
}

// rememberedFolder : le dossier du cookie, sans le choisir ni le vérifier.
func rememberedFolder(r *http.Request) fleetWide {
	c, err := r.Cookie(cookieFolder)
	if err != nil {
		return fleetWide{}
	}
	f, _ := url.QueryUnescape(c.Value)
	return fleetWide{Remembered: strings.TrimSpace(f)}
}

// requestedFolder : le dossier de ?dossier= (asked : le paramètre est là, même vide), sinon
// celui du cookie.
func requestedFolder(r *http.Request) (folder string, asked bool) {
	if v, ok := r.URL.Query()[paramFolder]; ok {
		if folder = strings.TrimSpace(v[0]); len(folder) > maxFolderLen {
			folder = ""
		}
		return folder, true
	}
	if c, err := r.Cookie(cookieFolder); err == nil {
		folder, _ = url.QueryUnescape(c.Value)
	}
	return folder, false
}

// hasFolder : le dossier a au moins une cible. Dans le doute (base illisible), oui : la page
// dira l'erreur elle-même.
func (s *Server) hasFolder(ctx context.Context, folder string) bool {
	ok, err := s.Store.HasFolder(ctx, folder)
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
	return out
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
			http.Error(w, "nom de dossier ou étiquettes invalides", http.StatusBadRequest)
			return
		}
		s.fail(w, err)
		return
	}
	w.Header().Set("HX-Refresh", "true")
	w.WriteHeader(http.StatusNoContent)
}
