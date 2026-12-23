package web

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/store"
)

func TestHistoryPage(t *testing.T) {
	st := seed(t)
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if code, body, _ := get(t, h, "GET", "/historique", nil); code != 200 || !strings.Contains(body, "Le suivi commence") || !strings.Contains(body, `href="/historique" aria-current="page"`) {
		t.Fatalf("avant le suivi %d :\n%s", code, body)
	}

	ctx := context.Background()
	if err := st.RecordHistory(ctx); err != nil {
		t.Fatal(err)
	}
	// lodash est monté : la faille disparaît.
	if err := st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}, ""); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordHistory(ctx); err != nil {
		t.Fatal(err)
	}
	code, body, _ := get(t, h, "GET", "/historique", nil)
	for _, want := range []string{"GHSA-aaaa-bbbb-cccc", "4.17.15", `→ <span class="fix">4.17.21</span>`, "corrigée", "Aujourd&#39;hui", "en 7 jours", `class="meta-frieze"`, "&#34;kind&#34;:&#34;frieze&#34;", "Mon &lt;blog&gt;"} {
		if code != 200 || !strings.Contains(body, want) {
			t.Errorf("%q absent (%d)", want, code)
		}
	}
	if _, body, _ = get(t, h, "GET", "/historique?kind=new&period=all", nil); strings.Contains(body, "GHSA-aaaa-bbbb-cccc") {
		t.Error("filtre « nouvelles » : la correction ne doit pas y être")
	}
	today := time.Now().Format(time.DateOnly)
	if _, body, _ = get(t, h, "GET", "/historique?day="+today, nil); !strings.Contains(body, "GHSA-aaaa-bbbb-cccc") || !strings.Contains(body, `class="dg-chip"`) {
		t.Error("le jour choisi sur la frise doit montrer sa correction")
	}
	if _, body, _ = get(t, h, "GET", "/historique?day=2001-01-01", nil); strings.Contains(body, "GHSA-aaaa-bbbb-cccc") {
		t.Error("un autre jour ne doit pas la montrer")
	}
}

func TestHistoryWith(t *testing.T) {
	d := historyQuery{Kind: "new", Period: "30", Noise: true}
	for _, c := range []struct{ key, val, want string }{
		{"kind", "", "/historique?noise=1&period=30#journal"},
		{"period", "7", "/historique?kind=new&noise=1#journal"},
		{"day", "2026-12-14", "/historique?day=2026-12-14&kind=new&noise=1#journal"},
		{"noise", "", "/historique?kind=new&period=30#journal"},
	} {
		if got := d.With(c.key, c.val); got != c.want {
			t.Errorf("With(%s, %q) = %s, attendu %s", c.key, c.val, got, c.want)
		}
	}
	d.Day, d.Period = time.Date(2026, 12, 14, 0, 0, 0, 0, time.Local), ""
	if got := d.With("period", "1"); got != "/historique?kind=new&noise=1&period=1#journal" {
		t.Errorf("choisir une période doit quitter le jour : %s", got)
	}
	if got := d.With("kind", "triage"); got != "/historique?day=2026-12-14&kind=triage&noise=1#journal" {
		t.Errorf("changer de genre garde le jour : %s", got)
	}
}

func TestFriezeScene(t *testing.T) {
	day := time.Date(2026, 12, 14, 0, 0, 0, 0, time.Local)
	hist := []store.HistoryDay{{Day: day.AddDate(0, 0, -1), Open: -1}, {Day: day, New: 2, NewSeverity: "CRITICAL", Resolved: 3, Open: 40}}
	var sc struct {
		Kind  string      `json:"kind"`
		First string      `json:"first"`
		Days  []friezeDay `json:"days"`
	}
	if err := json.Unmarshal([]byte(friezeScene(historyQuery{Period: "7", Day: day}, hist)), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Kind != "frieze" || sc.First != "13 déc." || len(sc.Days) != 2 {
		t.Fatalf("scène : %+v", sc)
	}
	if d := sc.Days[1]; d.Res != 3 || d.New != 2 || d.Color != "rose" || !d.On || !strings.Contains(d.Tip, "3 traitées, 2 nouvelles · 40 à traiter") || !strings.Contains(d.Href, "day=2026-12-14") {
		t.Errorf("jour choisi : %+v", d)
	}
	if d := sc.Days[0]; d.On || d.Color != "stone" || strings.Contains(d.Tip, "à traiter") {
		t.Errorf("jour vide : %+v", d)
	}
}

// Issue 49 : le journal dit une cause par ligne, se cherche, s'exporte, et chaque faille ou cible a
// sa frise.
func TestHistoryJournalPage(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.RecordHistory(ctx))
	must(st.SetTriage(ctx, "vps1/container:app123", "GHSA-aaaa-bbbb-cccc", store.StatusAccepted, "derrière un VPN", time.Time{}))
	must(st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}, ""))
	must(st.RecordHistory(ctx))
	srv, err := New(st, "", "test")
	must(err)
	h := srv.Handler()
	has := func(path string, want ...string) string {
		t.Helper()
		code, body, _ := get(t, h, "GET", path, nil)
		for _, w := range want {
			if code != 200 || !strings.Contains(body, w) {
				t.Errorf("%s : %q absent (%d)", path, w, code)
			}
		}
		return body
	}
	body := has("/historique", "Cette semaine", "Dans le temps", "geste accompli", "derrière un VPN", "risque accepté", `/historique/export?format=csv`, `name="project"`)
	if strings.Contains(body, "http-equiv") || strings.Contains(body, "%!") {
		t.Error("gabarit mal rendu")
	}
	has("/historique?q=lodash", "4.17.21", "Tout effacer")
	has("/historique?q=introuvable", "Rien sur cette période", "tout effacer")
	has("/historique/frise?vuln=GHSA-aaaa-bbbb-cccc", "corrigée", "risque accepté", "derrière un VPN", "Mon &lt;blog&gt;")
	has("/historique/frise?target="+url.QueryEscape("vps1/container:app123"), "corrigée", "tout le journal de la cible")
	if code, _, _ := get(t, h, "GET", "/historique/frise", nil); code != 400 {
		t.Errorf("frise de rien : %d", code)
	}
	csv := has("/historique/export?format=csv&period=all", "date,genre,", "GHSA-aaaa-bbbb-cccc", "derrière un VPN", "action_done")
	if strings.HasPrefix(csv, "\ufeff") {
		t.Error("marque BOM sans le séparateur d'Excel")
	}
	var rows []map[string]any
	must(json.Unmarshal([]byte(has("/historique/export?format=json&kind=resolved")), &rows))
	if len(rows) == 0 || rows[0]["to_version"] != "4.17.21" || rows[0]["count"].(float64) != 1 {
		t.Errorf("JSON : %v", rows)
	}
	if code, _, _ := get(t, h, "GET", "/historique/export?format=xml", nil); code != 400 {
		t.Errorf("format inconnu : %d", code)
	}
}

func TestHistoryDetailMatchesEntry(t *testing.T) {
	st := seed(t)
	ctx := context.Background()
	for _, err := range []error{
		st.UpsertVuln(ctx, store.Vuln{ID: "GHSA-dddd-eeee-ffff", Severity: "HIGH", Score: 7.5}),
		st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}, []store.PkgVuln{{VulnID: "GHSA-aaaa-bbbb-cccc", Fixed: "4.17.21"}, {VulnID: "GHSA-dddd-eeee-ffff", Fixed: "4.17.21"}}),
		st.RecordHistory(ctx),
		st.ReplacePackages(ctx, "image:sha256:blog", []store.Pkg{{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"}}, ""),
		st.RecordHistory(ctx),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	gs, _, err := st.HistoryJournal(ctx, store.WholeFleet, store.HistoryFilter{Kind: store.KindResolved})
	if err != nil || len(gs) != 1 || gs[0].Count != 2 {
		t.Fatalf("%v %+v", err, gs)
	}
	srv, err := New(st, "", "test")
	if err != nil {
		t.Fatal(err)
	}
	u := detailURL(historyQuery{}, &gs[0])
	_, body, _ := get(t, srv.Handler(), "GET", u, nil)
	if !strings.Contains(body, "GHSA-aaaa-bbbb-cccc") || !strings.Contains(body, "GHSA-dddd-eeee-ffff") {
		t.Errorf("%s :\n%s", u, body)
	}
}

func TestWhyDay(t *testing.T) {
	d := historyGroup{Entries: []historyEntry{
		{HistoryGroup: store.HistoryGroup{Kind: store.EventAdded, Count: 900, Relevant: 312, TargetName: "app"}},
		{HistoryGroup: store.HistoryGroup{Kind: store.EventNew, Count: 3, Relevant: 3, Package: "tar"}},
		{HistoryGroup: store.HistoryGroup{Kind: store.EventFixed, Relevant: 5000}},
	}}
	if got := whyDay(&d); got != "312 venues de la première analyse de app" {
		t.Error(got)
	}
	d.Entries[0].Relevant = 5
	if got := whyDay(&d); got != "" {
		t.Errorf("un petit jour ne s'explique pas : %q", got)
	}
}
