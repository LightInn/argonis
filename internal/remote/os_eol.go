package remote

import (
	"time"

	"github.com/LightInn/argonis/internal/store"
)

// ActionOSEnd : le système en fin de support d'un geste `os_eol`. Phase : `ended` (plus aucun
// correctif gratuit : ses failles en attente ne seront jamais corrigées) ou `pro` (Ubuntu après
// sa maintenance standard : correctifs seulement avec Ubuntu Pro, jusqu'à `extended`).
type ActionOSEnd struct {
	Distro          string   `json:"distro"`  // « Debian », « Ubuntu », « Alpine »
	Version         string   `json:"version"` // « 11 », « 20.04 », « 3.18 »
	Phase           string   `json:"phase"`
	EOL             string   `json:"eol"`                // fin du suivi gratuit (Debian : LTS comprise), AAAA-MM-JJ
	Extended        string   `json:"extended,omitempty"` // fin du support étendu (ELTS payant, Ubuntu Pro)
	Paid            bool     `json:"paid,omitempty"`     // Debian : le support payant ELTS court encore
	Next            string   `json:"next,omitempty"`     // version suivie vers laquelle migrer
	Offline         bool     `json:"offline,omitempty"`  // dates du repli embarqué (endoflife.date pas encore lu)
	Machines        []string `json:"machines"`
	Instances       []string `json:"instances"`
	Images          []string `json:"images"`
	Waiting         int      `json:"waiting"`          // failles en attente de ce système sur ces cibles
	WaitingRelevant int      `json:"waiting_relevant"` // dont celles qui vous concernent
}

func osEndOf(o *store.ActionOSEnd) *ActionOSEnd {
	if o == nil || o.OSEnd == nil {
		return nil
	}
	x := &ActionOSEnd{
		Distro: o.Distro, Version: o.Version, Phase: o.Phase, EOL: o.EOL.Format(time.DateOnly), Paid: o.Paid, Next: o.Next, Offline: o.Offline,
		Machines: nonNil(o.Machines), Instances: nonNil(o.Instances), Images: nonNil(o.Images), Waiting: o.Waiting, WaitingRelevant: o.WaitingRelevant,
	}
	if !o.Extended.IsZero() {
		x.Extended = o.Extended.Format(time.DateOnly)
	}
	return x
}
