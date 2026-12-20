package store

import (
	"sync"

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
	tags     sync.Map // vulnKey → impact.Tag
	platform sync.Map // vulnKey → *bool
	disputes sync.Map // vulnKey → *bool
}

var derived derivedCache

func (c *derivedCache) tag(id, summary, details string) impact.Tag {
	k := vulnKey{id, len(summary), len(details)}
	if v, ok := c.tags.Load(k); ok {
		if t, ok := v.(impact.Tag); ok {
			return t
		}
	}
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
	b := relevance.Disputed(summary, details)
	c.disputes.Store(k, &b)
	return &b
}
