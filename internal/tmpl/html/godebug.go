// Package template : html/template de la bibliothèque standard, recopié par go generate
// ./internal/tmpl (voir ce paquet) ; ce fichier-ci est propre à Argonis.
package template

// godebugSetting remplace internal/godebug, réservé à la bibliothèque standard : chaque
// réglage garde sa valeur par défaut, la plus sûre (htmlmetacontenturlescape : URL échappée
// dans <meta content>, jstmpllitinterp : pas d'action dans un gabarit littéral JavaScript).
type godebugSetting string

// Value : la valeur par défaut, comme sans GODEBUG.
func (godebugSetting) Value() string { return "" }

// IncNonDefault ne compte rien : la valeur n'est jamais autre que par défaut.
func (godebugSetting) IncNonDefault() {}
