package store

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/update"
)

var lagNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// lagReleases : v0.16.0 parue il y a deux jours, puis une par semaine.
func lagReleases(complete bool) argonisReleases {
	tags := []string{"v0.16.0", "v0.15.0", "v0.14.0", "v0.13.0", "v0.12.0", "v0.11.1", "v0.11.0"}
	rels := make([]update.Published, len(tags))
	for i, tag := range tags {
		rels[i] = update.Published{
			Tag: tag, Date: lagNow.Add(-48*time.Hour - time.Duration(i)*7*24*time.Hour).Format(time.RFC3339),
			Headline: "Nouveauté de " + tag,
		}
	}
	return argonisReleases{Releases: rels, Complete: complete}
}

func lagNodes(primary string, secondaries ...string) []Node {
	ns := []Node{
		{Name: "srv-a", Role: RolePrimary, Version: primary, LastSeen: lagNow},
		{Name: "srv-a.web1", Role: RolePrimary, Version: primary, LastSeen: lagNow.Add(time.Minute)},
	}
	for i := 0; i+1 < len(secondaries); i += 2 {
		ns = append(ns, Node{Name: secondaries[i], Role: RoleSecondary, Version: secondaries[i+1], LastSeen: lagNow, Interval: time.Hour})
	}
	return ns
}

// Le principal cinq versions derrière, un secondaire quatre : chacun son compte, le principal
// d'abord, et ce qu'apportent les versions manquantes, la plus récente d'abord.
func TestArgonisLagCounts(t *testing.T) {
	in := lagInput{
		nodes: lagNodes("v0.11.1", "srv-b", "v0.12.0"), self: ArgonisSelf{Version: "v0.11.1", Since: lagNow.Add(-90 * 24 * time.Hour)},
		latest: "v0.16.0", rels: lagReleases(true),
	}
	st := argonisLag(in, lagNow)
	if len(st.Lags) != 2 {
		t.Fatalf("retards : %+v", st.Lags)
	}
	p, n := st.Lags[0], st.Lags[1]
	if p.Name != "srv-a" || !p.Primary || p.Behind != 5 || p.AtLeast {
		t.Errorf("principal : %+v", p)
	}
	// srv-b (0.12.0) n'est pas derrière son principal (0.11.1) : il le suivra une fois celui-ci à jour.
	if n.Name != "srv-b" || n.Behind != 4 || n.NotFollowing || !n.Follows {
		t.Errorf("secondaire : %+v", n)
	}
	if len(st.Missing) != 5 || st.Missing[0].Tag != "v0.16.0" || st.Missing[4].Tag != "v0.12.0" {
		t.Errorf("versions manquantes : %+v", st.Missing)
	}
	if got := argonisTitle(st.Lags, st.Missing); got != "Argonis a 5 versions de retard sur srv-a et 4 sur srv-b : nouveauté de v0.16.0, et plus" {
		t.Errorf("titre : %q", got)
	}
}

// Une liste qui s'arrête avant la version de la machine : « au moins ».
func TestArgonisLagAtLeast(t *testing.T) {
	in := lagInput{nodes: lagNodes("v0.9.0"), self: ArgonisSelf{Version: "v0.9.0"}, latest: "v0.16.0", rels: lagReleases(false)}
	st := argonisLag(in, lagNow)
	if len(st.Lags) != 1 || st.Lags[0].Behind != 7 || !st.Lags[0].AtLeast || st.Lags[0].BehindText() != "au moins 7 versions de retard" {
		t.Fatalf("retard : %+v", st.Lags)
	}
	// Sans liste du tout (jamais lue), la dernière version suffit à dire qu'il y a du retard.
	in.rels = argonisReleases{}
	if st := argonisLag(in, lagNow); len(st.Lags) != 1 || st.Lags[0].BehindText() != "au moins 1 version de retard" {
		t.Fatalf("sans liste : %+v", st.Lags)
	}
}

// La mise à jour automatique du principal : rien tant qu'elle a le temps de passer, ni pour les
// secondaires qui le suivront ; dit quand la version est parue depuis plus d'un jour ou que
// l'installation a échoué.
func TestArgonisLagAutoUpdate(t *testing.T) {
	in := lagInput{
		nodes: lagNodes("v0.15.0", "srv-b", "v0.15.0"), self: ArgonisSelf{Version: "v0.15.0", Since: lagNow.Add(-30 * 24 * time.Hour), Auto: true},
		latest: "v0.16.0", rels: lagReleases(true),
	}
	recent := lagReleases(true)
	recent.Releases[0].Date = lagNow.Add(-3 * time.Hour).Format(time.RFC3339)
	in.rels = recent
	if st := argonisLag(in, lagNow); len(st.Lags) != 0 || !st.AutoSoon {
		t.Fatalf("parue il y a 3 h, installation automatique : rien à dire, %+v", st)
	}
	in.autoErr = "téléchargement refusé"
	st := argonisLag(in, lagNow)
	if len(st.Lags) != 2 || st.Lags[0].AutoFailed != "téléchargement refusé" || !st.Lags[1].Follows {
		t.Fatalf("échec de l'installation automatique : %+v", st.Lags)
	}
	in.autoErr, in.rels = "", lagReleases(true) // parue il y a deux jours : l'installation automatique n'a pas eu lieu
	if st := argonisLag(in, lagNow); len(st.Lags) != 2 || !st.Lags[0].Primary {
		t.Fatalf("parue il y a deux jours : %+v", st.Lags)
	}
}

// Un secondaire derrière son principal à jour : rien pendant qu'il a le temps de le suivre, puis
// « il ne suit pas le principal ». Une machine muette ou révoquée n'est pas comptée.
func TestArgonisLagSecondaryFollows(t *testing.T) {
	in := lagInput{
		nodes: lagNodes("v0.16.0", "srv-b", "v0.14.0"), self: ArgonisSelf{Version: "v0.16.0", Since: lagNow.Add(-time.Hour)},
		latest: "v0.16.0", rels: lagReleases(true),
	}
	if st := argonisLag(in, lagNow); len(st.Lags) != 0 {
		t.Fatalf("principal à jour depuis une heure, secondaire horaire : il suit, %+v", st.Lags)
	}
	in.self.Since = lagNow.Add(-4 * time.Hour)
	st := argonisLag(in, lagNow)
	if len(st.Lags) != 1 || !st.Lags[0].NotFollowing || st.Lags[0].PrimaryVersion != "v0.16.0" || st.Lags[0].Behind != 2 {
		t.Fatalf("quatre heures après : %+v", st.Lags)
	}
	if s := strings.Join(argonisSteps(st, st.Lags), "\n"); !strings.Contains(s, "il ne suit pas le principal, en v0.16.0") || !strings.Contains(s, "ARGONIS_FOLLOW_PRIMARY") {
		t.Errorf("étapes : %s", s)
	}
	// Sa mise à jour a échoué et il le dit : le geste le montre tout de suite, avec la raison.
	in.self.Since = lagNow.Add(-10 * time.Minute)
	in.nodes[2].FollowError = "mise à jour vers v0.16.0 en échec : api.github.com injoignable"
	st = argonisLag(in, lagNow)
	if len(st.Lags) != 1 || !st.Lags[0].NotFollowing {
		t.Fatalf("suivi en échec : %+v", st.Lags)
	}
	if s := strings.Join(argonisSteps(st, st.Lags), "\n"); !strings.Contains(s, "api.github.com injoignable") || !strings.Contains(s, "sudo argonis update") {
		t.Errorf("étapes du suivi en échec : %s", s)
	}
	in.nodes[2].FollowError = ""
	in.nodes[2].LastSeen = lagNow.Add(-10 * time.Hour)
	if st := argonisLag(in, lagNow); len(st.Lags) != 0 {
		t.Errorf("machine muette : déjà signalée comme telle, %+v", st.Lags)
	}
	in.nodes[2].LastSeen, in.nodes[2].Revoked = lagNow, true
	if st := argonisLag(in, lagNow); len(st.Lags) != 0 {
		t.Errorf("machine révoquée : %+v", st.Lags)
	}
}

// Une version de développement, ou une dernière version inconnue : rien.
func TestArgonisLagUnofficial(t *testing.T) {
	in := lagInput{nodes: lagNodes("v0.15.0-local", "srv-b", "dev"), latest: "v0.16.0", rels: lagReleases(true)}
	if st := argonisLag(in, lagNow); len(st.Lags) != 0 {
		t.Errorf("versions de développement : %+v", st.Lags)
	}
	in = lagInput{nodes: lagNodes("v0.15.0"), self: ArgonisSelf{Version: "v0.15.0"}}
	if st := argonisLag(in, lagNow); len(st.Lags) != 0 {
		t.Errorf("dernière version jamais vérifiée : %+v", st.Lags)
	}
}

// Le geste dans le plan : un seul, d'entretien, jamais urgent, sur les hôtes des machines en
// retard ; le plan d'un dossier qui n'a pas ces hôtes n'en parle pas.
func TestArgonisActionInPlan(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.TouchNode(ctx, "srv-a", RolePrimary, "v0.11.1", time.Hour, ""))
	secret, _, err := st.CreateJoinToken(ctx, time.Hour)
	must(t, err)
	must(t, st.JoinNode(ctx, secret, "srv-b", "clé", "v0.12.0"))
	must(t, st.TouchNode(ctx, "srv-b", RoleSecondary, "v0.12.0", time.Hour, ""))
	for _, n := range []string{"srv-a", "srv-b"} {
		must(t, st.SyncTargets(ctx, n, []Target{{ID: n + "/host", Kind: KindHost, Name: n, Node: n, Source: "host:" + n, State: "running"}}, ""))
	}
	must(t, st.SetMeta(ctx, MetaUpdateLatest, "v0.16.0"))
	must(t, st.SetArgonisReleases(ctx, lagReleases(true).Releases, true))
	must(t, st.NoteArgonisSelf(ctx, ArgonisSelf{Version: "v0.11.1"}, time.Now().Add(-48*time.Hour)))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	as := byKind(plan, ActArgonis)
	if len(as) != 1 {
		t.Fatalf("gestes : %+v", plan.Actions)
	}
	a := as[0]
	if a.ID != "argonis|v0.16.0" || a.Urgent || a.Relevant != 0 || a.Fixes != 0 || a.Command != "sudo argonis update" || len(a.Targets) != 2 {
		t.Errorf("geste : %+v", a)
	}
	if !strings.HasPrefix(a.Title, "Argonis a 5 versions de retard sur srv-a et 4 sur srv-b") {
		t.Errorf("titre : %q", a.Title)
	}
	if plan.Maintenance() != 1 || plan.Urgent != 0 {
		t.Errorf("entretien, pas urgent : %d d'entretien, %d urgents", plan.Maintenance(), plan.Urgent)
	}
	if p, _ := st.Actions(ctx, "srv-b", ""); len(byKind(p, ActArgonis)) != 1 {
		t.Errorf("filtre par machine : le geste vaut aussi pour srv-b")
	}
	// Un dossier sans ces machines : pas de geste.
	must(t, st.SetPlacement(ctx, []string{"srv-b/host"}, "client-a", ""))
	p, err := st.Actions(WithFolder(ctx, "client-a"), "", "")
	must(t, err)
	if as := byKind(p, ActArgonis); len(as) != 1 || len(as[0].Targets) != 1 || as[0].Targets[0].Name != "srv-b" {
		t.Errorf("dossier client-a : seulement srv-b, %+v", as)
	}
}

// Le titre ne prend pas une nouveauté qui commence par sa zone (« Chart Helm : … ») : la plus
// récente sans zone, sinon aucune phrase.
func TestArgonisTitlePhrase(t *testing.T) {
	lags := []ArgonisLag{{Name: "srv-a", Behind: 2}}
	zone := update.Published{Tag: "v0.15.0", Headline: "Chart Helm : rbac.pullSecrets nomme les secrets"}
	plain := update.Published{Tag: "v0.14.0", Headline: "Décider d'un geste entier"}
	if got := argonisTitle(lags, []update.Published{zone, plain}); got != "Argonis a 2 versions de retard sur srv-a : décider d'un geste entier, et plus" {
		t.Errorf("%q", got)
	}
	if got := argonisTitle(lags[:1], []update.Published{zone}); got != "Argonis a 2 versions de retard sur srv-a" {
		t.Errorf("%q", got)
	}
}

// Sans liste relue, la dernière version y entre quand même avec sa date : la grâce d'un jour
// laissée à l'installation automatique tient.
func TestNoteArgonisRelease(t *testing.T) {
	ctx := t.Context()
	st := openTest(t)
	if err := st.SetArgonisReleases(ctx, []update.Published{{Tag: "v0.15.0"}}, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := st.NoteArgonisRelease(ctx, update.Published{Tag: "v0.16.0", Date: "2026-12-20T10:00:00Z"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.NoteArgonisRelease(ctx, update.Published{Tag: "desktop-v0.12.0"}); err != nil {
		t.Fatal(err)
	}
	rels := st.storedReleases(ctx)
	if len(rels.Releases) != 2 || rels.Releases[0].Tag != "v0.16.0" || rels.Complete {
		t.Fatalf("%+v", rels)
	}
}

// Un principal déployé dans un cluster n'a pas d'hôte et ne se met pas à jour par argonis
// update : le geste paraît quand même dans la vue de la flotte, avec la commande du chart.
func TestArgonisKubernetesPrimary(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	must(t, st.TouchNode(ctx, "prod", RolePrimary, "v0.11.1", time.Hour, ""))
	must(t, st.SyncTargets(ctx, "prod", []Target{{ID: "prod/pod:web", Kind: KindContainer, Name: "web", Node: "prod", Source: "image:web", State: "running"}}, ""))
	must(t, st.SetMeta(ctx, MetaUpdateLatest, "v0.16.0"))
	must(t, st.SetArgonisReleases(ctx, lagReleases(true).Releases, true))
	must(t, st.NoteArgonisSelf(ctx, ArgonisSelf{Version: "v0.11.1", UpdatedBy: UpdatedByKubernetes}, time.Now().Add(-48*time.Hour)))
	plan, err := st.Actions(ctx, "", "")
	must(t, err)
	as := byKind(plan, ActArgonis)
	if len(as) != 1 || as[0].Command != helmUpgrade || len(as[0].Targets) != 0 ||
		!strings.Contains(strings.Join(as[0].Steps, "\n"), "se met à jour par son chart") {
		t.Fatalf("geste : %+v", as)
	}
	// La release et l'espace de noms lus dans le pod : la commande à lancer telle quelle.
	const own = "helm upgrade argonis-prod oci://ghcr.io/lightinn/charts/argonis -n plateforme --reuse-values"
	must(t, st.NoteArgonisSelf(ctx, ArgonisSelf{Version: "v0.11.1", UpdatedBy: UpdatedByKubernetes, Upgrade: own}, time.Now().Add(-48*time.Hour)))
	if p, _ := st.Actions(ctx, "", ""); len(byKind(p, ActArgonis)) != 1 || byKind(p, ActArgonis)[0].Command != own {
		t.Errorf("commande du pod : %+v", byKind(p, ActArgonis))
	}
	must(t, st.SetPlacement(ctx, []string{"prod/pod:web"}, "client-a", ""))
	if p, _ := st.Actions(WithFolder(ctx, "client-a"), "", ""); len(byKind(p, ActArgonis)) != 0 {
		t.Errorf("un dossier ne parle pas d'un principal sans hôte")
	}
}

// « et 1 autre », pas « et 1 autres ».
func TestArgonisStepsOthers(t *testing.T) {
	st := ArgonisState{Latest: "v0.16.0"}
	for _, tag := range []string{"v0.16.0", "v0.15.0", "v0.14.0", "v0.13.0", "v0.12.0"} {
		st.Missing = append(st.Missing, update.Published{Tag: tag})
	}
	if s := argonisSteps(st, nil)[0]; !strings.Contains(s, "v0.13.0 ; et 1 autre.") {
		t.Errorf("%q", s)
	}
}
