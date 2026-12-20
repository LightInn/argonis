package web

import (
	"errors"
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
type scope struct{ Folder string }

// FolderName : voir folderOf.
func (s scope) FolderName() string { return s.Folder }

// folderOf renvoie le dossier d'une page restreinte à un dossier ("" sinon).
func folderOf(d any) string {
	if f, ok := d.(interface{ FolderName() string }); ok {
		return f.FolderName()
	}
	return ""
}

// folderLabel : le nom d'un dossier tel qu'il s'affiche.
func folderLabel(f string) string {
	if f == store.NoFolder {
		return "sans dossier"
	}
	return f
}

// scopeOf : le dossier de la requête (voir scoped).
func scopeOf(r *http.Request) scope { return scope{store.FolderScope(r.Context())} }

// scoped restreint une page au dossier demandé : ?dossier=x le choisit (et le garde dans
// un cookie), ?dossier= l'oublie, sinon le cookie décide.
func scoped(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		folder := ""
		if v, ok := r.URL.Query()[paramFolder]; ok {
			folder = strings.TrimSpace(v[0])
			if len(folder) > maxFolderLen {
				folder = ""
			}
			c := &http.Cookie{Name: cookieFolder, Value: url.QueryEscape(folder), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: true}
			if folder == "" {
				c.MaxAge = -1
			}
			http.SetCookie(w, c)
		} else if c, err := r.Cookie(cookieFolder); err == nil {
			folder, _ = url.QueryUnescape(c.Value)
		}
		if folder != "" {
			r = r.WithContext(store.WithFolder(r.Context(), folder))
		}
		h(w, r)
	}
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
	var ids []string
	for _, t := range ov.Targets {
		if slices.Contains(r.PostForm["id"], t.ID) {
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
