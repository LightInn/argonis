package storetest

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/store"
)

// Traces : ce que FolderTraces a posé hors du dossier client-a, à chercher dans les réponses
// d'un accès limité à ce dossier.
type Traces struct {
	// Names : ce qui ne doit jamais sortir (machines, cibles, projets, note d'une décision).
	Names []string
	// IDs : les identifiants à demander (cibles, failles) : un lecteur limité les devine.
	IDs []string
	// Elsewhere : une faille présente sur l'autre dossier seulement ; sa fiche répond comme
	// une faille inconnue.
	Elsewhere string
	// Shared : le geste de reconstruction partagé par les deux dossiers, qui porte pour toute la
	// flotte le dépôt et le Dockerfile de l'image de srv-secret.
	Shared string
}

// Les failles posées par FolderTraces : l'une part (paquet monté partout, fiche purgée),
// l'autre reste sur srv-secret seulement, la troisième est celle de l'outil partagé.
const (
	vulnGone   = "GHSA-gone-gone-gone"
	vulnOnly   = "GHSA-only-secr-etbb"
	vulnShared = "GHSA-qsqs-qsqs-qsqs"
	sevHigh    = "HIGH"
)

// traceTargets : les cibles que FolderTraces pose autour de celles de srv-secret et de vps1.
type traceTargets struct {
	secret, mine    store.Target // déjà posées (srv-secret, client-b ; vps1, client-a)
	jobs, old, free store.Target // srv-secret, sa cible retirée ensuite, srv-libre (hors dossier)
	tool, mirror    store.Target // la même image dans les deux dossiers : un geste partagé
	// builtA, builtB : une image construite par chaque dossier sur la même Alpine finie, donc
	// un geste de reconstruction partagé ; celle de srv-secret porte son dépôt (étiquette OCI,
	// dépôt connecté, ligne FROM de son Dockerfile).
	builtA, builtB        store.Target
	debug, ms, qs, debug9 store.Pkg
}

// Ce que porte l'image construite de srv-secret : son dépôt, son Dockerfile.
const (
	otherRepo       = "https://forge.exemple.fr/secret-b/depot-prive.git"
	otherRepoKey    = "forge.exemple.fr/secret-b/depot-prive"
	otherDockerfile = "secret-build/Dockerfile"
	alpineEnd       = "Alpine:v3.20"
)

func newTraceTargets(secret, mine store.Target) traceTargets {
	c := func(id, name, image, source string) store.Target {
		return store.Target{ID: id, Kind: store.KindContainer, Name: name, Image: image, Source: source, State: "running"}
	}
	t := traceTargets{
		secret: secret, mine: mine,
		jobs:   c("srv-secret/container:jobs", "secret-app-jobs", "secret-jobs:1", "image:secret-jobs"),
		old:    c("srv-secret/container:ancien", "secret-app-ancien", "secret-jobs:1", "image:secret-jobs"),
		free:   c("srv-libre/container:libre", "libre-app-1", "libre:1", "image:libre"),
		tool:   c("vps1/container:outil", "outil-1", "outil:2", "image:outil"),
		mirror: c("srv-secret/container:miroir", "secret-app-miroir", "outil:2", "image:outil"),
		debug:  store.Pkg{Ecosystem: ecoNpm, Name: "debug", Version: "2.6.8"},
		ms:     store.Pkg{Ecosystem: ecoNpm, Name: "ms", Version: "2.0.0"},
		qs:     store.Pkg{Ecosystem: ecoNpm, Name: "qs", Version: "6.0.0"},
		debug9: store.Pkg{Ecosystem: ecoNpm, Name: "debug", Version: "2.6.9"},
	}
	t.builtA = c("vps1/container:construit-a", "construit-a", "registry.exemple.fr/clienta/app:1", "image:construit-a")
	t.builtB = c("srv-secret/container:construit-b", "secret-app-construit", "registry.exemple.fr/secret-b/app:1", "image:construit-b")
	t.builtA.Own, t.builtA.ImageDigest = true, "sha256:construit-a"
	t.builtB.Own, t.builtB.ImageDigest = true, "sha256:construit-b"
	t.jobs.CoolifyName = "Appli secrète jobs"
	// Développée (dépôt git) : sa faille partie est pertinente, et figure dans « Corrigé ».
	t.free.CoolifyName, t.free.CoolifyProject, t.free.CoolifyGit = "Appli libre", "Projet libre", "forge.exemple.fr/libre main abc"
	return t
}

// FolderTraces pose, autour d'un parc où client-a=node:vps1 et client-b=node:srv-secret, ce
// que la base garde hors des constats, dans l'autre dossier et hors de tout dossier :
//   - des décisions de suivi sur des failles parties (« Suivies et disparues »), l'une avec
//     sa note ;
//   - une cible retirée de srv-secret, avec sa décision ;
//   - une machine hors dossier, srv-libre, avec sa décision sur une faille partie ;
//   - l'historique de ces failles, dont l'une a perdu sa fiche (purgée) ;
//   - une faille présente sur srv-secret seulement (oracle d'existence) ;
//   - une source en échec sur srv-secret ;
//   - la revérification d'un geste partagé par les deux dossiers (une image qui tourne dans
//     chacun), en échec avec un message qui nomme srv-secret ;
//   - un risque accepté en vigueur sur srv-secret, avec sa note, et un autre sur un geste
//     entier de srv-secret (export d'audit) ;
//   - une image construite dans chaque dossier sur la même Alpine finie (un geste de
//     reconstruction partagé), celle de srv-secret avec son dépôt (étiquette OCI, connecté)
//     et la ligne FROM de son Dockerfile.
//
// secret et mine sont les cibles déjà posées sur srv-secret et vps1 : leurs machines sont
// resynchronisées avec elles.
func FolderTraces(tb testing.TB, st *store.Store, secret, mine store.Target) Traces {
	tb.Helper()
	t := newTraceTargets(secret, mine)
	t.place(tb, st)
	t.recheckShared(tb, st)
	t.leave(tb, st)
	shared := t.sharedBuild(tb, st)
	names := []string{"srv-secret", "secret-app", "Appli secrète", "client-b", "srv-libre", "libre-app", "Appli libre", "Projet libre", "note secrète", "secret-b", "depot-prive", "secret-build"}
	for _, n := range names {
		if strings.Contains(mine.Name+mine.CoolifyName, n) {
			tb.Fatalf("%q est aussi dans la cible de client-a", n)
		}
	}
	return Traces{
		Names:     names,
		IDs:       []string{t.jobs.ID, t.old.ID, t.mirror.ID, t.free.ID, vulnGone, vulnOnly, "srv-libre", shared},
		Elsewhere: vulnOnly,
		Shared:    shared,
	}
}

// place pose les cibles, leurs failles et les décisions, puis l'historique.
func (t traceTargets) place(tb testing.TB, st *store.Store) {
	tb.Helper()
	ctx := tb.Context()
	must := mustOf(tb)
	must(st.ReplacePackages(ctx, t.jobs.Source, []store.Pkg{t.debug, t.ms}, ""))
	must(st.ReplacePackages(ctx, t.free.Source, []store.Pkg{t.debug}, ""))
	must(st.ReplacePackages(ctx, t.tool.Source, []store.Pkg{t.qs}, ""))
	t.placeBuilds(tb, st)
	must(st.SyncTargets(ctx, "srv-secret", []store.Target{t.secret, t.jobs, t.old, t.mirror, t.builtB}, ""))
	must(st.SyncTargets(ctx, "srv-libre", []store.Target{t.free}, ""))
	must(st.SyncTargets(ctx, "vps1", []store.Target{t.mine, t.tool, t.builtA}, ""))
	for _, v := range []struct {
		id    string
		pkg   store.Pkg
		fixed string
	}{{vulnGone, t.debug, "2.6.9"}, {vulnOnly, t.ms, "2.0.1"}, {vulnShared, t.qs, "6.0.4"}} {
		must(st.UpsertVuln(ctx, store.Vuln{ID: v.id, Summary: "Expression régulière lente", Severity: sevHigh, Score: 7.5}))
		must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: v.pkg.Ecosystem, Name: v.pkg.Name, Version: v.pkg.Version}, []store.PkgVuln{{VulnID: v.id, Fixed: v.fixed}}))
	}
	must(st.SetTriage(ctx, t.jobs.ID, vulnGone, store.StatusAccepted, "note secrète du client b", time.Time{}))
	must(st.SetTriage(ctx, t.old.ID, vulnGone, store.StatusFalsePositive, "code jamais appelé", time.Time{}))
	must(st.SetTriage(ctx, t.free.ID, vulnGone, store.StatusAccepted, "réseau isolé", time.Time{}))
	must(st.SetTriage(ctx, t.jobs.ID, vulnOnly, store.StatusInProgress, "", time.Time{}))
	must(st.RecordHistory(ctx))
}

// placeBuilds : les deux images construites sur une Alpine finie, la source de celle de
// srv-secret, son dépôt connecté et la ligne FROM de son Dockerfile.
func (t traceTargets) placeBuilds(tb testing.TB, st *store.Store) {
	tb.Helper()
	ctx := tb.Context()
	must := mustOf(tb)
	musl := store.Pkg{Ecosystem: alpineEnd, Name: "musl", Version: "1.2.5-r0", Location: "lib/apk/db/installed"}
	for _, src := range []string{t.builtA.Source, t.builtB.Source} {
		must(st.ReplacePackages(ctx, src, []store.Pkg{musl}, ""))
	}
	must(st.UpsertVuln(ctx, store.Vuln{ID: "ALPINE-FIN", Severity: sevHigh, Score: 7.5}))
	must(st.SetPackageVulns(ctx, store.PkgKey{Ecosystem: musl.Ecosystem, Name: musl.Name, Version: musl.Version}, []store.PkgVuln{{VulnID: "ALPINE-FIN", Fixed: "1.2.5-r1"}}))
	must(st.SetImageOrigin(ctx, t.builtB.Source, otherRepo, "0123456789abcdef0123456789abcdef01234567"))
	must(st.SetMeta(ctx, store.MetaRepoKeys, otherRepoKey))
	must(st.ReplaceBumps(ctx, "depot-prive-b", []store.Bump{{
		ID: "secret-run", Scope: "depot-prive-b", Repo: "depot-prive-b", File: otherDockerfile, Line: 3, Kind: "image", Name: "alpine", Current: "3.20", Latest: "3.25",
		Link: "https://" + otherRepoKey + "/blob/main/" + otherDockerfile + "#L3",
	}}))
}

// sharedBuild vérifie que le geste de reconstruction est bien partagé par les deux dossiers et
// porte, pour toute la flotte, le dépôt et le Dockerfile de srv-secret, sans quoi le parcours
// d'un accès limité ne prouverait rien ; il rend son identifiant.
func (t traceTargets) sharedBuild(tb testing.TB, st *store.Store) string {
	tb.Helper()
	plan, err := st.Actions(tb.Context(), "", "")
	mustOf(tb)(err)
	for _, a := range plan.Actions {
		if a.OnTarget(t.builtA.ID) && a.OnTarget(t.builtB.ID) && slices.ContainsFunc(a.Builds, func(b store.ActionBuild) bool {
			return b.Dockerfile != nil && b.Dockerfile.File == otherDockerfile && strings.Contains(b.Repo, "depot-prive")
		}) {
			return a.ID
		}
	}
	tb.Fatalf("aucun geste de reconstruction partagé avec le dépôt de srv-secret : %+v", plan.Actions)
	return ""
}

// recheckShared : la revérification du geste de l'image partagée, en échec : son message
// nomme srv-secret.
func (t traceTargets) recheckShared(tb testing.TB, st *store.Store) {
	tb.Helper()
	ctx := tb.Context()
	must := mustOf(tb)
	plan, err := st.Actions(ctx, "", "")
	must(err)
	i := slices.IndexFunc(plan.Actions, func(a store.Action) bool { return a.OnTarget(t.tool.ID) && a.OnTarget(t.mirror.ID) })
	if i < 0 {
		tb.Fatal("aucun geste partagé entre les deux dossiers")
	}
	_, err = st.RequestRecheck(ctx, plan.Actions[i].ID)
	must(err)
	_, err = st.TakeTargetScans(ctx)
	must(err)
	must(st.FinishRechecks(ctx, time.Now(), store.RecheckEnd{Err: errors.New("srv-secret : délai dépassé")}))
}

// leave fait partir la faille (paquet monté partout, cible retirée, fiche purgée) et pose la
// source en échec.
func (t traceTargets) leave(tb testing.TB, st *store.Store) {
	tb.Helper()
	ctx := tb.Context()
	must := mustOf(tb)
	must(st.ReplacePackages(ctx, t.jobs.Source, []store.Pkg{t.ms}, ""))
	must(st.ReplacePackages(ctx, t.free.Source, []store.Pkg{t.debug9}, ""))
	must(st.SyncTargets(ctx, "srv-secret", []store.Target{t.secret, t.jobs, t.mirror, t.builtB}, ""))
	must(st.RecordHistory(ctx))
	must(st.PruneSources(ctx))
	if _, err := st.GetVuln(ctx, store.WholeFleet, vulnGone); err == nil {
		tb.Fatal("la fiche de la faille partie devait être purgée")
	}
	must(st.ReplaceScanSources(ctx, "srv-secret", []string{"docker"}, []report.Source{{Kind: "docker", Error: "srv-secret : socket Docker illisible"}}, true))
	// Une décision en vigueur dans l'autre dossier, avec sa note et son auteur : l'export
	// d'audit (colonnes de décision, « Décisions » du Markdown) ne la sort que pour lui.
	must(st.SetTriage(store.WithActor(ctx, store.ActorPassword, ""), t.mirror.ID, vulnShared, store.StatusAccepted, "note secrète acceptée", time.Time{}))
	// Et un risque accepté sur un geste entier de l'autre dossier (« Décisions », export).
	plan, err := st.Actions(ctx, "", "")
	must(err)
	i := slices.IndexFunc(plan.Actions, func(a store.Action) bool { return slices.Contains(a.Vulns, vulnOnly) })
	if i < 0 {
		tb.Fatal("aucun geste pour la faille de srv-secret")
	}
	_, err = st.SetActionDecision(store.WithActor(ctx, store.ActorPassword, ""), plan.Actions[i].ID, store.StatusAccepted, "note secrète du geste", time.Time{})
	must(err)
}

func mustOf(tb testing.TB) func(error) {
	tb.Helper()
	return func(err error) {
		tb.Helper()
		if err != nil {
			tb.Fatal(err)
		}
	}
}
