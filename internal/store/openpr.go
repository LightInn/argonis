package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Ouverture d'une PR par Argonis : le web (ou l'API) dépose une demande, le collecteur, seul à
// détenir le jeton d'écriture GitHub, la prend et dépose le résultat.
const (
	MetaOpenPRRequest      = "open_pr_request" // la demande en attente (une seule à la fois)
	MetaOpenPRResultPrefix = "open_pr_result:" // + DeclKey : le dernier résultat pour cette ligne
)

// Refus d'une demande d'ouverture de PR (le texte est montré tel quel à l'utilisateur).
var (
	ErrOpenPRNotFound    = errors.New("action ou déclaration introuvable : le plan a changé, rechargez la page")
	ErrOpenPRNotOpenable = errors.New("cette ligne a déjà une PR (ou n'a pas de version plus récente connue)")
	ErrOpenPRBusy        = errors.New("une demande d'ouverture de PR est déjà en cours : patientez quelques secondes")
)

// OpenPRRequest : la ligne de version à monter, et de quoi dire pourquoi dans le corps de la PR.
// Tout vient du plan d'action calculé par le serveur, jamais du client.
// Les clés JSON gardent le nom des champs : une demande en attente écrite par une version
// précédente reste lisible.
type OpenPRRequest struct {
	Repo    string `json:"Repo"`
	File    string `json:"File"`
	Name    string `json:"Name"`
	Line    int    `json:"Line"`
	Current string `json:"Current"`
	Latest  string `json:"Latest"`
	// Beyond : la dernière version connue de la ligne quand la PR vise plus bas, dans la série en
	// cours (vide : Latest est la dernière).
	Beyond      string    `json:"Beyond,omitempty"`
	ActionID    string    `json:"ActionID"`
	ActionTitle string    `json:"ActionTitle"`
	Vulns       []string  `json:"Vulns"`
	Fixes       int       `json:"Fixes"`
	Exploited   int       `json:"Exploited"`
	Priority    int       `json:"Priority"`
	At          time.Time `json:"At"`
}

// OpenPRResult : l'issue d'une demande. State : pending, ok ou error.
type OpenPRResult struct {
	State    string    `json:"state"`
	URL      string    `json:"url,omitempty"`
	Number   int       `json:"number,omitempty"`
	Existing bool      `json:"existing,omitempty"` // la PR existait déjà : rien n'a été créé
	Message  string    `json:"message,omitempty"`
	At       time.Time `json:"at"`
}

// DeclKey identifie une ligne déclarée (dépôt, fichier, nom) pour y ranger le résultat.
func DeclKey(repo, file, name string) string {
	sum := sha256.Sum256([]byte(repo + "\x00" + file + "\x00" + name))
	return hex.EncodeToString(sum[:8])
}

// CanOpenPR : la déclaration a une version cible connue et aucune PR ne la touche. Une PR fusionnée
// compte aussi : la ligne a déjà bougé dans le dépôt, seul le dernier balayage ne l'a pas encore vu.
func (d ActionDecl) CanOpenPR() bool {
	if d.Name == "" || d.File == "" || d.Line <= 0 || d.Latest == "" || d.Current == "" || !newerVersion(d.Latest, d.Current) {
		return false
	}
	return d.PR == nil && len(d.PRs) == 0
}

// CanOpenPR : une des déclarations de l'action se prête à l'ouverture d'une PR.
func (a *Action) CanOpenPR() bool {
	return slices.ContainsFunc(a.Declared, ActionDecl.CanOpenPR)
}

// RequestOpenPR vérifie, d'après le plan d'action actuel, que la ligne (dépôt, fichier) de l'action se prête
// à l'ouverture d'une PR, puis dépose la demande pour le collecteur.
func (s *Store) RequestOpenPR(ctx context.Context, actionID, repo, file string) (OpenPRRequest, error) {
	plan, err := s.Actions(ctx, "", "")
	if err != nil {
		return OpenPRRequest{}, err
	}
	i := slices.IndexFunc(plan.Actions, func(a Action) bool { return a.ID == actionID })
	if i < 0 {
		return OpenPRRequest{}, ErrOpenPRNotFound
	}
	a := plan.Actions[i]
	j := slices.IndexFunc(a.Declared, func(d ActionDecl) bool { return d.Repo == repo && d.File == file })
	if j < 0 {
		return OpenPRRequest{}, ErrOpenPRNotFound
	}
	d := a.Declared[j]
	if !d.CanOpenPR() {
		return OpenPRRequest{}, ErrOpenPRNotOpenable
	}
	req := OpenPRRequest{
		Repo: d.Repo, File: d.File, Name: d.Name, Line: d.Line, Current: d.Current, Latest: d.Latest, Beyond: d.beyond,
		ActionID: a.ID, ActionTitle: a.Title, Vulns: a.Vulns, Fixes: a.Fixes, Exploited: a.Exploited, Priority: a.Priority, At: time.Now().UTC(),
	}
	if pending, _ := s.Meta(ctx, MetaOpenPRRequest); pending != "" {
		return OpenPRRequest{}, ErrOpenPRBusy
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return OpenPRRequest{}, err
	}
	if err := s.SetMeta(ctx, MetaOpenPRRequest, string(raw)); err != nil {
		return OpenPRRequest{}, err
	}
	_ = s.SetOpenPRResult(ctx, req.Repo, req.File, req.Name, OpenPRResult{State: "pending", At: req.At})
	return req, nil
}

// TakeOpenPRRequest prend la demande en attente (collecteur).
func (s *Store) TakeOpenPRRequest(ctx context.Context) (OpenPRRequest, bool, error) {
	raw, err := s.TakeMeta(ctx, MetaOpenPRRequest)
	if err != nil || raw == "" {
		return OpenPRRequest{}, false, err
	}
	var req OpenPRRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		return OpenPRRequest{}, false, fmt.Errorf("demande d'ouverture de PR illisible : %w", err)
	}
	return req, true, nil
}

// SetOpenPRResult enregistre l'issue d'une demande.
func (s *Store) SetOpenPRResult(ctx context.Context, repo, file, name string, r OpenPRResult) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.SetMeta(ctx, MetaOpenPRResultPrefix+DeclKey(repo, file, name), string(raw))
}

// OpenPRResultFor lit le dernier résultat pour cette ligne (ok vaut false s'il n'y en a pas).
func (s *Store) OpenPRResultFor(ctx context.Context, repo, file, name string) (OpenPRResult, bool) {
	raw, _ := s.Meta(ctx, MetaOpenPRResultPrefix+DeclKey(repo, file, name))
	if raw == "" {
		return OpenPRResult{}, false
	}
	var r OpenPRResult
	if json.Unmarshal([]byte(raw), &r) != nil {
		return OpenPRResult{}, false
	}
	return r, true
}

// ReadyToMerge : une PR ouverte (ni brouillon ni conflit) dont le CI est vert, qui corrige au moins
// une faille qui vous concerne : à fusionner maintenant. Jamais une montée majeure ou vers une autre
// série (ActionPR.Prepare), qui se prépare, ni un logiciel qui doit en attendre un autre.
func (a *Action) ReadyToMerge() bool {
	return a.Relevant > 0 && !a.waits && slices.ContainsFunc(a.Declared, func(d ActionDecl) bool {
		return d.PR != nil && d.PR.State == prOpen && !d.PR.Prepare && d.PR.CI == "success"
	})
}

// ReadyFirst met en tête les actions dont une PR est prête à fusionner, sans changer l'ordre
// de priorité à l'intérieur de chaque groupe : fusionner ne coûte qu'un clic.
func ReadyFirst(acts []Action) {
	slices.SortStableFunc(acts, func(p, q Action) int { return boolCmp(q.ReadyToMerge(), p.ReadyToMerge()) })
}

// ReadyCount : combien d'actions ont une PR prête à fusionner.
func ReadyCount(acts []Action) int {
	n := 0
	for _, a := range acts {
		if a.ReadyToMerge() {
			n++
		}
	}
	return n
}
