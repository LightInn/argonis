package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
	"github.com/LightInn/argonis/internal/store/storetest"
)

func veilleSample() []*veilleRow {
	day := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	cited := store.Announcement{ID: "1", Feed: "https://lists.exemple.org/rss", Title: "OpenSSL : correctif annoncé", Published: day, Matches: []string{"openssl"}}
	latest := []store.Announcement{
		{ID: "2", Feed: "https://blog.exemple.net/atom", Title: "Bulletin de la semaine", Published: day.AddDate(0, 0, 2)},
		cited, // une annonce qui cite l'inventaire est aussi parmi les dernières
	}
	advice := &store.Finding{
		FindingTarget:  &store.FindingTarget{TargetID: "srv-a", TargetName: "srv-a"},
		FindingVuln:    &store.FindingVuln{VulnID: "GHSA-aaaa", Severity: "HIGH"},
		FindingPackage: &store.FindingPackage{Package: "left-pad", Ecosystem: "npm"},
		FirstSeen:      day.AddDate(0, 0, 1),
	}
	return veilleRows([]store.Announcement{cited}, latest, []*store.Finding{advice})
}

func veilleTitles(rows []*veilleRow) string {
	var out []string
	for _, r := range rows {
		out = append(out, r.Title)
	}
	return strings.Join(out, " | ")
}

// Annonces et avis dans un seul tableau : ce qui touche l'inventaire d'abord, sans doublon, puis
// ce que l'adresse demande.
func TestVeilleList(t *testing.T) {
	const openssl, bulletin, advice = "OpenSSL : correctif annoncé", "Bulletin de la semaine", "GHSA-aaaa"
	for query, want := range map[string]string{
		"":                                     advice + " | " + openssl + " | " + bulletin,
		"f=nature:est:avis":                    advice,
		"f=concerne:est:non":                   bulletin,
		"f=source:est:lists.exemple.org":       openssl,
		"f=nature:est:annonce&tri=-date":       bulletin + " | " + openssl,
		"q=LEFT-PAD":                           advice,
		"q=srv-a":                              advice,
		"q=introuvable":                        "",
		"tri=annonce":                          bulletin + " | " + advice + " | " + openssl,
		"f=concerne:est:oui&f=nature:est:avis": advice,
	} {
		q, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		v, rows := veilleList(q, veilleSample())
		if got := veilleTitles(rows); got != want {
			t.Errorf("%q : %q, attendu %q", query, got, want)
		}
		if got := []int{v.Bar.Tabs[0].Count, v.Bar.Tabs[1].Count, v.Bar.Tabs[2].Count}; got[0] != 3 || got[1] != 1 || got[2] != 1 {
			t.Errorf("%q : les comptes des vues ne dépendent pas du filtre : %v", query, got)
		}
	}
}

// La page : vide, puis filtrée, puis sans résultat.
func TestVeillePage(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	s, _ := New(st, "", "test")
	h := s.Handler()
	page := func(path string, wants ...string) {
		t.Helper()
		code, body, _ := get(t, h, "GET", path, nil)
		if code != 200 {
			t.Fatalf("%s : %d", path, code)
		}
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s : %q absent", path, want)
			}
		}
	}
	page("/veille", "Rien d'annoncé pour vous", "Rien pour l'instant")
	if _, err := st.SaveAnnouncements(ctx, "https://lists.exemple.org/rss", []store.Announcement{
		{ID: "1", Title: "Correctif annoncé", Link: "https://lists.exemple.org/1", Matches: []string{"openssl"}},
		{ID: "2", Title: "Lien douteux", Link: "javascript:alert(1)"},
	}); err != nil {
		t.Fatal(err)
	}
	page("/veille", `1 annonce cite`, "2 lignes", "<code>openssl</code>", "lists.exemple.org")
	page("/veille?f=concerne:est:oui", "1 ligne", "Correctif annoncé")
	page("/veille?q=introuvable", "Aucune annonce ne correspond", "Effacer les filtres")
	if _, body, _ := get(t, h, "GET", "/veille", nil); strings.Contains(body, `href="javascript:`) {
		t.Error("le lien d'un flux ne doit pas pouvoir exécuter de script")
	}
}
