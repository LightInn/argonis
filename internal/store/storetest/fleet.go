package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"

	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/report"
	"github.com/LightInn/argonis/internal/services"
	"github.com/LightInn/argonis/internal/store"
)

// Fleet est le parc du banc des verrous d'écriture : un principal (son hôte et une quinzaine
// de conteneurs) et un secondaire d'une centaine de conteneurs, environ 15 000 paquets
// distincts et 15 000 fiches de failles. Il joue aussi OSV (QueryBatch, GetVuln) : le
// collecteur le traverse comme en production, inventaire, rapprochement, fiches.
//
// Le parc ne dépend que de la graine : le banc (go test) et l'outil des binaires réels
// (tools/perf/locks) le reconstruisent à l'identique.
type Fleet struct {
	Primary   string // nom du principal
	Host      []report.Package
	Local     []report.Container
	Images    map[string][]report.Package // paquets de chaque image (principal et secondaire)
	Secondary report.Report               // envoi complet du secondaire (toutes ses images)
	// Secondaries : tous les secondaires (NewFleetScaled), le premier étant Secondary.
	Secondaries []report.Report

	mu       sync.Mutex
	vulnsOf  map[store.PkgKey][]string // fiches de chaque paquet
	affected map[string][]store.PkgKey // paquets touchés par chaque fiche
	modified map[string]time.Time      // date de modification de chaque fiche
	fetched  int
}

// Tailles du parc.
const (
	fleetLocalImages     = 12
	fleetLocalContainers = 14
	fleetSecImages       = 80
	fleetSecContainers   = 100
	fleetBaseDebian      = 400 // noms Debian communs aux images
	fleetImageDebian     = 150 // paquets Debian par image
	fleetHostDebian      = 1200
	fleetSharedNpm       = 4000 // noms npm partagés entre projets
	fleetImageSharedNpm  = 150
	fleetImageOwnNpm     = 70 // dépendances propres à l'image
	fleetKernelVulns     = 7000
)

// Littéraux des paquets générés.
const (
	ecoDebian12  = "Debian:12"
	dpkgStatus   = "var/lib/dpkg/status"
	npmLock      = "app/package-lock.json"
	stateRunning = "running"
)

// fleetEpoch : date de modification des fiches au départ.
var fleetEpoch = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

// NewFleet construit le parc.
func NewFleet(seed uint64) *Fleet { return NewFleetScaled(seed, 1) }

// sides : la lettre des images de chaque secondaire (« s » pour le premier).
const sides = "stuvwxyz"

// NewFleetScaled construit un parc de n secondaires semblables (n ≤ 8) : n = 3 donne environ
// 320 cibles et 55 000 constats. Le premier secondaire est celui de NewFleet.
func NewFleetScaled(seed uint64, n int) *Fleet {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // G404 : données de test reproductibles
	f := &Fleet{
		Primary: "principal", Images: map[string][]report.Package{},
		vulnsOf: map[store.PkgKey][]string{}, affected: map[string][]store.PkgKey{}, modified: map[string]time.Time{},
	}
	f.Host = hostPackages(r, "6.1.0-21")
	for i := range fleetLocalImages {
		f.Images[imageID("p", i)] = imagePackages(r, "p", i)
	}
	for i := range fleetLocalContainers {
		img := i % fleetLocalImages
		f.Local = append(f.Local, report.Container{
			Name: fmt.Sprintf("app%02d-%012d", i, i), Image: fmt.Sprintf("ghcr.io/moi/app%02d:latest", img),
			ImageID: imageID("p", img), State: stateRunning, PublicPorts: publicPorts(i),
		})
	}
	for k := range n {
		f.Secondaries = append(f.Secondaries, f.secondary(r, k))
	}
	f.Secondary = f.Secondaries[0]
	f.assignVulns(r, n)
	return f
}

// secondary construit le k-ième secondaire (« secondaire », puis « secondaire2 »…).
func (f *Fleet) secondary(r *rand.Rand, k int) report.Report {
	node, side := "secondaire", sides[k:k+1]
	if k > 0 {
		node += strconv.Itoa(k + 1)
	}
	sec := report.Report{
		Node: node, Version: "test", IntervalS: 3600, HostName: node, DockerOK: true,
		Host: report.Inventory{Packages: hostPackages(r, "6.1.0-25")}, Images: map[string]report.Inventory{},
	}
	for i := range fleetSecImages {
		ps := imagePackages(r, side, i)
		f.Images[imageID(side, i)] = ps
		sec.Images[imageID(side, i)] = report.Inventory{Packages: ps}
	}
	for i := range fleetSecContainers {
		img := i % fleetSecImages
		sec.Containers = append(sec.Containers, report.Container{
			Name: fmt.Sprintf("svc%03d", i), Image: fmt.Sprintf("registry.local/%ssvc%02d:1.%d", strings.Repeat(side, min(k, 1)), img, i%3),
			ImageID: imageID(side, img), State: stateRunning, PublicPorts: publicPorts(i),
		})
	}
	sec.Services = services.Detect(sec.Host.Packages, nil, false)
	return sec
}

func imageID(side string, i int) string { return fmt.Sprintf("sha256:%s%062d", side, i) }

func publicPorts(i int) []string {
	if i%5 == 0 {
		return []string{"0.0.0.0:443->443/tcp"}
	}
	return nil
}

func hostPackages(r *rand.Rand, kernel string) []report.Package {
	ps := make([]report.Package, 0, 3+fleetHostDebian)
	// Le noyau d'abord (assignVulns le prend en tête), puis des services de l'hôte
	// (internal/services les reconnaît à leurs paquets).
	ps = append(ps, report.Package{Ecosystem: ecoDebian12, Name: "linux", Version: kernel, Location: dpkgStatus},
		report.Package{Ecosystem: ecoDebian12, Name: "postgresql-15", Version: "15.4-0+deb12u1", Location: dpkgStatus},
		report.Package{Ecosystem: ecoDebian12, Name: "mariadb-server", Version: "1:10.11.4-1~deb12u1", Location: dpkgStatus})
	for i := range fleetHostDebian {
		ps = append(ps, report.Package{Ecosystem: ecoDebian12, Name: fmt.Sprintf("libhost%04d", i), Version: fmt.Sprintf("2.%d.%d-1", i%9, r.IntN(2)), Location: dpkgStatus})
	}
	return ps
}

func imagePackages(r *rand.Rand, side string, img int) []report.Package {
	ps := make([]report.Package, 0, fleetImageDebian+fleetImageSharedNpm+fleetImageOwnNpm)
	for _, n := range r.Perm(fleetBaseDebian)[:fleetImageDebian] {
		ps = append(ps, report.Package{Ecosystem: ecoDebian12, Name: fmt.Sprintf("libdeb%03d", n), Version: fmt.Sprintf("1.%d.%d-1", n%7, r.IntN(2)), Location: dpkgStatus})
	}
	for _, n := range r.Perm(fleetSharedNpm)[:fleetImageSharedNpm] {
		ps = append(ps, report.Package{Ecosystem: ecoNpm, Name: fmt.Sprintf("lib-%04d", n), Version: fmt.Sprintf("%d.%d.0", 1+n%4, r.IntN(2)), Location: npmLock, DevOnly: r.IntN(6) == 0})
	}
	for k := range fleetImageOwnNpm {
		ps = append(ps, report.Package{Ecosystem: ecoNpm, Name: fmt.Sprintf("%s%02d-dep-%03d", side, img, k), Version: "0.1.0", Location: npmLock, Dep: "direct"})
	}
	return ps
}

// assignVulns répartit les fiches : le noyau en porte des milliers (les deux machines en
// partagent une partie), chaque image quelques dépendances propres vulnérables, et un peu
// de paquets partagés.
func (f *Fleet) assignVulns(r *rand.Rand, secs int) {
	link := func(k store.PkgKey, id string) {
		f.vulnsOf[k] = append(f.vulnsOf[k], id)
		f.affected[id] = append(f.affected[id], k)
		f.modified[id] = fleetEpoch
	}
	kern := func(ps []report.Package) store.PkgKey { return key(ps[0]) }
	for i := range fleetKernelVulns {
		id := fmt.Sprintf("DEBIAN-CVE-%d-%05d", 2020+i%6, i)
		if i < fleetKernelVulns*2/3 {
			link(kern(f.Host), id)
		}
		if i >= fleetKernelVulns/3 {
			link(kern(f.Secondaries[0].Host.Packages), id) // même noyau sur tous les secondaires
		}
	}
	n := 0
	seen := map[store.PkgKey]bool{}
	for _, img := range fleetImageIDs(secs) {
		for _, p := range f.Images[img] {
			k := key(p)
			if seen[k] {
				continue
			}
			seen[k] = true
			for range vulnsFor(r, p) {
				n++
				link(k, fmt.Sprintf("GHSA-%04x-%04x-%04x", n%65536, (n*7)%65536, (n*13)%65536))
			}
		}
	}
}

// fleetImageIDs : les images, principal puis secondaire, dans l'ordre (le tirage en dépend).
func fleetImageIDs(n int) []string {
	out := make([]string, 0, fleetLocalImages+n*fleetSecImages)
	for i := range fleetLocalImages {
		out = append(out, imageID("p", i))
	}
	for k := range n {
		for i := range fleetSecImages {
			out = append(out, imageID(sides[k:k+1], i))
		}
	}
	return out
}

// vulnsFor : le nombre de fiches d'un paquet d'image.
func vulnsFor(r *rand.Rand, p report.Package) int {
	switch {
	case strings.Contains(p.Name, "-dep-"):
		return r.IntN(3) // ~70 fiches par image
	case p.Ecosystem == ecoNpm && r.IntN(25) == 0:
		return 1 + r.IntN(2)
	case p.Ecosystem != ecoNpm && r.IntN(30) == 0:
		return 1
	}
	return 0
}

func key(p report.Package) store.PkgKey {
	return store.PkgKey{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
}

// Vulns renvoie le nombre de fiches du parc.
func (f *Fleet) Vulns() int { return len(f.affected) }

// Fetched renvoie le nombre de fiches téléchargées depuis la création du parc.
func (f *Fleet) Fetched() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetched
}

// Touch marque n fiches comme modifiées chez OSV (elles seront téléchargées de nouveau).
func (f *Fleet) Touch(n int, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 0
	for id := range f.affected {
		if i == n {
			return
		}
		f.modified[id] = at
		i++
	}
}

// QueryBatch joue la requête groupée d'OSV.
func (f *Fleet) QueryBatch(_ context.Context, pkgs []osv.Package) ([][]osv.Ref, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]osv.Ref, len(pkgs))
	for i, p := range pkgs {
		for _, id := range f.vulnsOf[store.PkgKey{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}] {
			out[i] = append(out[i], osv.Ref{ID: id, Modified: f.modified[id]})
		}
	}
	return out, nil
}

// GetVuln joue le téléchargement d'une fiche : quelques Ko, comme les vraies.
func (f *Fleet) GetVuln(_ context.Context, id string) (*osvschema.Vulnerability, []byte, error) {
	raw, err := f.Raw(id)
	if err != nil {
		return nil, nil, err
	}
	v, err := osv.ParseVuln(raw)
	return v, raw, err
}

// Raw renvoie le JSON d'une fiche.
func (f *Fleet) Raw(id string) ([]byte, error) {
	f.mu.Lock()
	f.fetched++
	ks, mod := f.affected[id], f.modified[id]
	f.mu.Unlock()
	if ks == nil {
		return nil, fmt.Errorf("%s : fiche inconnue", id)
	}
	var aff []string
	for _, k := range ks {
		aff = append(aff, fmt.Sprintf(`{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"99.0.0"}]}]}`, k.Ecosystem, k.Name))
	}
	cve := "CVE-" + id[strings.LastIndex(id, "-")-4:]
	if strings.HasPrefix(id, "GHSA") {
		cve = fmt.Sprintf("CVE-2025-%05d", len(id)*1000+int(id[5])%97*31+int(id[10])%89)
	}
	return fmt.Appendf(nil, `{"id":%q,"modified":%q,"published":"2026-01-02T10:00:00Z","aliases":[%q],"summary":"Flaw in %s","details":%q,`+
		`"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[%s],`+
		`"references":[{"type":"WEB","url":"https://example.org/%s"}]}`,
		id, mod.Format(time.RFC3339), cve, ks[0].Name, strings.Repeat(lorem, 6), strings.Join(aff, ","), id), nil
}
