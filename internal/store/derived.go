package store

import (
	"hash/fnv"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/LightInn/argonis/internal/impact"
	"github.com/LightInn/argonis/internal/relevance"
)

// Ce qui se déduit du seul texte d'une faille (catégorie d'impact, « autre plateforme », contestée)
// passe par des expressions régulières qui parcourent plusieurs milliers de caractères.
// Une page recalculait ça pour chaque constat à chaque affichage : des dizaines de secondes
// pour quelques milliers de failles. Le résultat est donc gardé pour la durée du processus,
// clé = identifiant + longueur des textes (une fiche modifiée change presque toujours de longueur).

type vulnKey struct {
	id         string
	summaryLen int
	detailsLen int
}

type derivedCache struct {
	tags     sync.Map     // vulnKey → impact.Tag
	platform sync.Map     // vulnKey → *bool
	disputes sync.Map     // vulnKey → *bool
	computed atomic.Int64 // passages des règles (le budget du calcul exige zéro : voir RefreshVulnTexts)
}

var derived derivedCache

func (c *derivedCache) tag(id, summary, details string) impact.Tag {
	k := vulnKey{id, len(summary), len(details)}
	if v, ok := c.tags.Load(k); ok {
		if t, ok := v.(impact.Tag); ok {
			return t
		}
	}
	c.computed.Add(1)
	t := impact.Classify(id, summary, details)
	c.tags.Store(k, t)
	return t
}

func (c *derivedCache) otherPlatform(id, summary, details string) *bool {
	k := vulnKey{id, len(summary), len(details)}
	if v, ok := c.platform.Load(k); ok {
		if b, ok := v.(*bool); ok {
			return b
		}
	}
	c.computed.Add(1)
	b := relevance.OtherPlatform(summary, details)
	c.platform.Store(k, &b)
	return &b
}

func (c *derivedCache) disputed(id, summary, details string) *bool {
	k := vulnKey{id, len(summary), len(details)}
	if v, ok := c.disputes.Load(k); ok {
		if b, ok := v.(*bool); ok {
			return b
		}
	}
	c.computed.Add(1)
	b := relevance.Disputed(summary, details)
	c.disputes.Store(k, &b)
	return &b
}

// Le classement du texte d'une fiche est aussi rangé avec elle (colonne vulns.derived), calculé
// par le collecteur quand il l'écrit : un processus qui démarre (le dashboard) n'a plus à passer
// les expressions régulières sur toutes les fiches, plusieurs secondes de CPU par millier de
// fiches longues. La valeur porte l'empreinte des règles : quand elles changent, le collecteur
// recalcule les fiches (RefreshVulnTexts) et, en attendant, la lecture retombe sur le cache
// ci-dessus.

// textVersion : empreinte des règles de texte (catégorie d'impact, plateforme, contestée).
var textVersion = func() string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(impact.Rules() + relevance.TextRules()))
	return strconv.FormatUint(uint64(h.Sum32()), 36)
}()

// textMax : la longueur des détails lue par l'instantané (substr(details, 1, 4000), en caractères).
const textMax = 4000

// vulnText : ce que les règles de texte disent d'une fiche.
type vulnText struct {
	impact                  string
	otherPlatform, disputed bool
}

// classifyText applique les règles au résumé court et au début des détails, comme l'instantané.
func classifyText(id, summary, details string) vulnText {
	details = firstChars(details, textMax)
	return vulnText{
		impact:        impact.Classify(id, summary, details).Code,
		otherPlatform: relevance.OtherPlatform(summary, details),
		disputed:      relevance.Disputed(summary, details),
	}
}

func (t vulnText) encode() string {
	return textVersion + "|" + t.impact + "|" + flag(t.otherPlatform) + flag(t.disputed)
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// decodeText lit la colonne derived ; faux si elle manque ou vient d'autres règles.
func decodeText(s string) (vulnText, bool) {
	rest, ok := strings.CutPrefix(s, textVersion+"|")
	if !ok {
		return vulnText{}, false
	}
	code, flags, ok := strings.Cut(rest, "|")
	if !ok || len(flags) != 2 {
		return vulnText{}, false
	}
	return vulnText{impact: code, otherPlatform: flags[0] == '1', disputed: flags[1] == '1'}, true
}

// Valeurs partagées par les vulnRow (jamais modifiées).
var (
	textTrue  = true
	textFalse = false
)

func boolRef(b bool) *bool {
	if b {
		return &textTrue
	}
	return &textFalse
}

// firstChars : les n premiers caractères de s (substr de SQLite compte en caractères).
func firstChars(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}
