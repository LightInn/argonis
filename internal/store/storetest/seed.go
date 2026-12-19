// Package storetest remplit une base avec un parc réaliste, pour les tests de charge
// et les mesures du dashboard : plusieurs machines (hôte, VM Incus, k3s), des dizaines
// d'images qui partagent une base Debian, des milliers de failles avec leurs textes.
package storetest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/store"
)

// Scale décrit la taille du parc généré.
type Scale struct {
	Nodes        int // machines (la première est le principal)
	Images       int // sources distinctes (images)
	Targets      int // conteneurs, répartis sur les machines et les images
	BasePackages int // paquets Debian communs à toutes les images
	AppPackages  int // paquets npm propres à chaque image
	Vulns        int // fiches de failles
}

// Realistic correspond à une vingtaine de projets perso et ceux du travail, sur
// quelques machines : de l'ordre de 30 000 constats.
var Realistic = Scale{Nodes: 6, Images: 45, Targets: 150, BasePackages: 260, AppPackages: 700, Vulns: 4000}

// Small sert aux tests rapides.
var Small = Scale{Nodes: 2, Images: 4, Targets: 8, BasePackages: 40, AppPackages: 60, Vulns: 200}

const lorem = "A flaw was found in the parsing routine. When processing a crafted request, an attacker can trigger an out-of-bounds read " +
	"leading to a denial of service or possibly remote code execution. This issue affects versions before the fixed release. " +
	"Users are advised to upgrade. The vulnerability exists because the length field is not validated against the buffer size. "

// Seed remplit st. Le résultat ne dépend que de seed.
func Seed(ctx context.Context, st *store.Store, sc Scale, seed uint64) error {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // G404 : données de test reproductibles, pas de secret
	now := time.Now().UTC()

	// Paquets : une base Debian commune (versions qui varient un peu d'une image à l'autre)
	// et des paquets npm propres à chaque application.
	type pkg struct{ eco, name, version string }
	base := make([]pkg, sc.BasePackages)
	for i := range base {
		base[i] = pkg{"Debian:12", fmt.Sprintf("libdeb%03d", i), fmt.Sprintf("1.%d.%d-1", i%7, r.IntN(3))}
	}
	var keys []store.PkgKey
	seen := map[store.PkgKey]bool{}
	sources := make([][]store.Pkg, sc.Images)
	for img := range sources {
		var ps []store.Pkg
		for _, b := range base {
			v := b.version
			if r.IntN(10) == 0 { // image plus ancienne : autre version
				v = strings.Replace(v, "-1", "-0", 1)
			}
			ps = append(ps, store.Pkg{Ecosystem: b.eco, Name: b.name, Version: v, Location: "var/lib/dpkg/status"})
		}
		for j := 0; j < sc.AppPackages; j++ {
			// Les dépendances npm se recoupent beaucoup d'un projet à l'autre.
			n := r.IntN(sc.AppPackages * 3)
			ps = append(ps, store.Pkg{
				Ecosystem: ecoNpm, Name: fmt.Sprintf("npm-lib-%04d", n), Version: fmt.Sprintf("%d.%d.0", n%5, r.IntN(4)),
				Location: "app/package-lock.json", DevOnly: r.IntN(5) == 0,
			})
		}
		for _, p := range ps {
			k := store.PkgKey{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
		sources[img] = ps
	}

	// Fiches de failles.
	sevs := []string{osv.Critical, osv.High, osv.High, osv.Medium, osv.Medium, osv.Medium, osv.Low, osv.Low, ""}
	var cves []string
	for i := 0; i < sc.Vulns; i++ {
		cve := fmt.Sprintf("CVE-%d-%05d", 2018+i%8, i)
		cves = append(cves, cve)
		id := cve
		if i%3 == 0 {
			id = fmt.Sprintf("GHSA-%04x-%04x-%04x", i, i*7, i*13)
		}
		sev := sevs[r.IntN(len(sevs))]
		score := map[string]float64{osv.Critical: 9.8, osv.High: 7.5, osv.Medium: 5.3, osv.Low: 3.1}[sev]
		details := strings.Repeat(lorem, 2+r.IntN(8))
		if i%11 == 0 {
			details += " This only affects Windows installations."
		}
		raw := fmt.Sprintf(`{"id":%q,"summary":"Flaw %d","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}`, id, i)
		err := st.UpsertVuln(ctx, store.Vuln{
			ID: id, Summary: fmt.Sprintf("Out-of-bounds read in component %d allows denial of service", i),
			Details: details, Severity: sev, Score: score, CVEs: []string{cve}, Published: now.Add(-time.Duration(r.IntN(900*24)) * time.Hour),
			Modified: now, Raw: raw,
		})
		if err != nil {
			return err
		}
	}
	vulnID := func(i int) string {
		if i%3 == 0 {
			return fmt.Sprintf("GHSA-%04x-%04x-%04x", i, i*7, i*13)
		}
		return cves[i]
	}

	// Rapprochement : les paquets Debian ont beaucoup de failles, les paquets npm peu.
	for _, k := range keys {
		var n int
		switch {
		case k.Ecosystem != ecoNpm && r.IntN(3) == 0:
			n = 1 + r.IntN(8)
		case k.Ecosystem == ecoNpm && r.IntN(25) == 0:
			n = 1 + r.IntN(3)
		}
		var pv []store.PkgVuln
		for j := 0; j < n; j++ {
			fixed := ""
			if r.IntN(2) == 0 {
				fixed = "9.9.9"
			}
			pv = append(pv, store.PkgVuln{VulnID: vulnID(r.IntN(sc.Vulns)), Fixed: fixed})
		}
		if err := st.SetPackageVulns(ctx, k, dedup(pv)); err != nil {
			return err
		}
	}

	// Cibles : un hôte par machine et des conteneurs répartis.
	srcID := func(node, img int) string { return fmt.Sprintf("node%d/image:sha256-%04d", node, img) }
	written := map[string]bool{}
	for n := 0; n < sc.Nodes; n++ {
		node := fmt.Sprintf("node%d", n)
		if n == 0 {
			node = "principal"
		}
		ts := []store.Target{{ID: node + "/host", Kind: "host", Name: node, Source: srcID(n, 0)}}
		for t := n; t < sc.Targets; t += sc.Nodes {
			img := t % sc.Images
			tg := store.Target{
				ID: fmt.Sprintf("%s/ctr-%03d", node, t), Kind: "container", Name: fmt.Sprintf("app-%03d", t),
				Image: fmt.Sprintf("registry.local/app-%02d:latest", img), Source: srcID(n, img), State: "running",
			}
			if t%4 == 0 {
				tg.CoolifyName, tg.CoolifyProject, tg.CoolifyGit = fmt.Sprintf("projet-%02d", img), fmt.Sprintf("Projet %d", img%12), "git@github.com:me/app.git"
			}
			if t%5 == 0 {
				tg.CoolifyFQDN = fmt.Sprintf("https://app%d.example.org", t)
			}
			ts = append(ts, tg)
		}
		if err := st.SyncTargets(ctx, node, ts, ""); err != nil {
			return err
		}
		for _, tg := range ts {
			if written[tg.Source] {
				continue
			}
			written[tg.Source] = true
			img, _ := strconv.Atoi(tg.Source[strings.LastIndex(tg.Source, "-")+1:]) // nom fabriqué par Seed
			if err := st.ReplacePackages(ctx, tg.Source, sources[img%len(sources)], ""); err != nil {
				return err
			}
		}
	}

	// KEV et EPSS.
	var kev []intel.KEV
	var epss []intel.EPSS
	for i, c := range cves {
		if i%97 == 0 {
			kev = append(kev, intel.KEV{CVE: c, Name: "exploited", Ransomware: i%3 == 0})
		}
		epss = append(epss, intel.EPSS{CVE: c, Score: r.Float64() * r.Float64() * r.Float64(), Percentile: r.Float64()})
	}
	if err := st.ReplaceKEV(ctx, kev); err != nil {
		return err
	}
	if err := st.SaveEPSS(ctx, cves, epss); err != nil {
		return err
	}
	// Quelques décisions de suivi.
	for i := 0; i < 40; i++ {
		t := fmt.Sprintf("principal/ctr-%03d", (i*sc.Nodes)%max(sc.Targets, 1))
		if err := st.SetTriage(ctx, t, vulnID(r.IntN(sc.Vulns)), store.StatusFalsePositive, "test", time.Time{}); err != nil {
			return err
		}
	}
	return nil
}

func dedup(pv []store.PkgVuln) []store.PkgVuln {
	seen := map[string]bool{}
	var out []store.PkgVuln
	for _, v := range pv {
		if !seen[v.VulnID] {
			seen[v.VulnID] = true
			out = append(out, v)
		}
	}
	return out
}

// ecoNpm : écosystème des paquets d'application générés
const ecoNpm = "npm"
