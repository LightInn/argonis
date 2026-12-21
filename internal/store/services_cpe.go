package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/LightInn/argonis/internal/intel"
	"github.com/LightInn/argonis/internal/osv"
	"github.com/LightInn/argonis/internal/relevance"
	"github.com/LightInn/argonis/internal/services"
)

// Failles des services qu'OSV ne connaît pas, rapprochées par leur CPE (NVD) : un serveur du
// dépôt de son éditeur (MongoDB, PostgreSQL du PGDG, Redis de packages.redis.io) ou installé à
// la main. Le collecteur lit chaque produit entier une fois par jour (intel.NVD.Product) et
// garde ses plages de versions ; l'instantané les compare à la version de chaque service, et
// les failles touchées deviennent des constats ordinaires, rangés sous le geste du service.
const cpeSchema = `
CREATE TABLE IF NOT EXISTS cpe_products (
	cpe TEXT PRIMARY KEY,
	fetched_at TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	tried_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS cpe_ranges (
	cpe TEXT NOT NULL,
	cve TEXT NOT NULL,
	exact TEXT NOT NULL DEFAULT '',
	start_incl TEXT NOT NULL DEFAULT '',
	start_excl TEXT NOT NULL DEFAULT '',
	end_incl TEXT NOT NULL DEFAULT '',
	end_excl TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cpe_ranges_cpe ON cpe_ranges(cpe);
CREATE INDEX IF NOT EXISTS cpe_ranges_cve ON cpe_ranges(cve);
`

// EcoNVD : écosystème des constats rapprochés par CPE (le « paquet » est le serveur lui-même).
const EcoNVD = "NVD"

// cpeMark : début de la fiche brute d'une faille venue du NIST par CPE. Une fiche d'OSV de même
// identifiant (OSV reprend des CVE) n'est jamais remplacée par la nôtre.
const cpeMark = `{"argonis":"nvd-cpe"`

// ByCPE : les failles de ce service se rapprochent par son CPE (OSV ne le décrit pas : paquet du
// dépôt de l'éditeur ou pas de paquet du tout), et sa version est connue.
func (h HostService) ByCPE() bool {
	if h.Version == "" || (!h.Vendor && h.Package != "") {
		return false
	}
	p, ok := services.Lookup(h.Name)
	return ok && len(p.CPE) > 0
}

// cpeKey : le « paquet » des constats rapprochés par CPE d'un service.
func cpeKey(h *HostService) PkgKey {
	name := h.Package
	if name == "" {
		name = h.Name
	}
	return PkgKey{Ecosystem: EcoNVD, Name: name, Version: h.Version}
}

// CPEWanted : les produits (« redis:redis ») à lire au NIST : ceux d'un service présent qui se
// rapproche par CPE, jamais lus ou lus il y a plus de maxAge, sauf échec il y a moins de retry.
func (s *Store) CPEWanted(ctx context.Context, maxAge, retry time.Duration) ([]string, error) {
	wanted, err := s.cpeInUse(ctx)
	if err != nil || len(wanted) == 0 {
		return nil, err
	}
	now := time.Now()
	err = s.each(ctx, `SELECT cpe, fetched_at, error, tried_at FROM cpe_products`, func(r *sql.Rows) error {
		var c, fetched, msg, tried string
		if err := r.Scan(&c, &fetched, &msg, &tried); err != nil {
			return err
		}
		fresh := fetched != "" && now.Sub(ParseTime(fetched)) < maxAge
		waiting := msg != "" && now.Sub(ParseTime(tried)) < retry
		if fresh || waiting {
			delete(wanted, c)
		}
		return nil
	})
	out := make([]string, 0, len(wanted))
	for c := range wanted {
		out = append(out, c)
	}
	slices.Sort(out)
	return out, err
}

// cpeInUse : les produits des services présents qui se rapprochent par CPE.
func (s *Store) cpeInUse(ctx context.Context) (map[string]bool, error) {
	wanted := map[string]bool{}
	err := s.each(ctx, `SELECT DISTINCT s.name, s.package, s.version, s.vendor FROM services s JOIN targets t ON t.id = s.target_id
WHERE t.present = 1 AND s.version <> ''`, func(r *sql.Rows) error {
		var h HostService
		if err := r.Scan(&h.Name, &h.Package, &h.Version, &h.Vendor); err != nil {
			return err
		}
		if h.ByCPE() {
			p, _ := services.Lookup(h.Name)
			for _, c := range p.CPE {
				wanted[c] = true
			}
		}
		return nil
	})
	return wanted, err
}

// CPEError note l'échec de lecture d'un produit : il n'est retenté qu'après le délai d'attente.
func (s *Store) CPEError(ctx context.Context, cpe, msg string) error {
	_, err := s.exec(ctx, `INSERT INTO cpe_products(cpe, error, tried_at) VALUES (?, ?, ?)
ON CONFLICT(cpe) DO UPDATE SET error=excluded.error, tried_at=excluded.tried_at`, cpe, msg, now())
	return err
}

// ReplaceCPE remplace les failles connues d'un produit, en gardant la date de première détection.
func (s *Store) ReplaceCPE(ctx context.Context, cpe string, vulns []intel.CPEVuln) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		first, err := cpeFirstSeen(ctx, tx, cpe)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM cpe_ranges WHERE cpe = ?`, cpe); err != nil {
			return err
		}
		ts := now()
		for _, v := range vulns {
			if err := insertCPEVuln(ctx, tx, cpe, v, cmp.Or(first[v.CVE], ts)); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM vulns WHERE raw LIKE ? AND id NOT IN (SELECT cve FROM cpe_ranges)
			AND id NOT IN (SELECT vuln_id FROM package_vulns)`, cpeMark+"%"); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO cpe_products(cpe, fetched_at, error, tried_at) VALUES (?, ?, '', ?)
ON CONFLICT(cpe) DO UPDATE SET fetched_at=excluded.fetched_at, error='', tried_at=excluded.tried_at`, cpe, ts, ts)
		return err
	})
}

// cpeFirstSeen : la première détection de chaque faille déjà connue du produit.
func cpeFirstSeen(ctx context.Context, tx *sql.Tx, cpe string) (map[string]string, error) {
	first := map[string]string{}
	err := eachRow(ctx, tx, func(r *sql.Rows) error {
		var cve, at string
		if err := r.Scan(&cve, &at); err != nil {
			return err
		}
		first[cve] = at
		return nil
	}, `SELECT cve, MIN(first_seen) FROM cpe_ranges WHERE cpe = ? GROUP BY cve`, cpe)
	return first, err
}

// insertCPEVuln écrit les plages d'une faille du produit, et sa fiche.
func insertCPEVuln(ctx context.Context, tx *sql.Tx, cpe string, v intel.CPEVuln, seen string) error {
	for _, r := range v.Ranges {
		if _, err := tx.ExecContext(ctx, `INSERT INTO cpe_ranges(cpe, cve, exact, start_incl, start_excl, end_incl, end_excl, first_seen)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, cpe, v.CVE, r.Exact, r.StartIncl, r.StartExcl, r.EndIncl, r.EndExcl, seen); err != nil {
			return err
		}
	}
	return upsertCPEVuln(ctx, tx, v)
}

// upsertCPEVuln écrit la fiche d'une faille du NIST, sauf si OSV en a déjà une de même nom.
func upsertCPEVuln(ctx context.Context, tx *sql.Tx, v intel.CPEVuln) error {
	raw := cpeRaw(v)
	av, imports, minor := encodeFeatures(relevance.ParseFeatures(raw))
	summary := osv.ShortSummary("", v.Description)
	res, err := tx.ExecContext(ctx, `
INSERT INTO vulns(id, summary, details, severity, score, cves, published, modified, refs, raw, av, imports, minor, feat_v, derived)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET summary=excluded.summary, details=excluded.details, severity=excluded.severity,
	score=excluded.score, published=excluded.published, modified=excluded.modified, refs=excluded.refs, raw=excluded.raw,
	av=excluded.av, feat_v=excluded.feat_v, derived=excluded.derived
WHERE vulns.raw LIKE ?`,
		v.CVE, summary, v.Description, v.Severity, v.Score, v.CVE, fmtTime(v.Published),
		fmtTime(v.Modified), strings.Join(v.Refs, "\n"), raw, av, imports, minor, relevance.FeaturesVersion,
		classifyText(v.CVE, summary, v.Description).encode(), cpeMark+"%")
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil // fiche d'OSV : la sienne fait foi, avec ses propres CVE
	}
	return setVulnCVEs(ctx, tx, v.CVE, []string{v.CVE})
}

// cpeRaw : la fiche brute, au format d'OSV pour ce qui sert (vecteur CVSS : accès réseau ou local).
func cpeRaw(v intel.CPEVuln) string {
	type sev struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	}
	doc := struct {
		Argonis  string `json:"argonis"`
		ID       string `json:"id"`
		Severity []sev  `json:"severity,omitempty"`
	}{Argonis: "nvd-cpe", ID: v.CVE}
	if v.Vector != "" {
		doc.Severity = []sev{{Type: "CVSS", Score: v.Vector}}
	}
	b, _ := json.Marshal(doc) // champs simples : aucune erreur possible
	return string(b)
}

// cpeRange : une plage de versions d'une faille rapprochée par CPE.
type cpeRange struct {
	cve       string
	r         intel.CPERange
	firstSeen time.Time
}

// loadCPERanges : les plages connues, par produit (« redis:redis »).
func (s *Store) loadCPERanges(ctx context.Context) (map[string][]cpeRange, error) {
	out := map[string][]cpeRange{}
	err := s.each(ctx, `SELECT cpe, cve, exact, start_incl, start_excl, end_incl, end_excl, first_seen FROM cpe_ranges ORDER BY cpe, cve`, func(r *sql.Rows) error {
		var c, seen string
		var x cpeRange
		if err := r.Scan(&c, &x.cve, &x.r.Exact, &x.r.StartIncl, &x.r.StartExcl, &x.r.EndIncl, &x.r.EndExcl, &seen); err != nil {
			return err
		}
		x.firstSeen = ParseTime(seen)
		out[c] = append(out[c], x)
		return nil
	})
	return out, err
}

// cpeHit : le « paquet » d'un service rapproché par CPE, sur une cible.
type cpeHit struct {
	key PkgKey
	agg *pkgAgg
	svc *HostService
}

// addCPE ajoute aux entrées de l'instantané les failles des services rapprochés par CPE : pour
// chaque service, les failles dont une plage contient sa version. Le même produit à la même
// version partage ses failles d'une machine à l'autre.
func (in *snapInputs) addCPE(ranges map[string][]cpeRange) {
	if len(ranges) == 0 {
		return
	}
	in.cpe = map[string][]cpeHit{}
	aggs := map[PkgKey]*pkgAgg{}
	for id, hs := range in.services {
		for i := range hs {
			if x, ok := in.cpeHit(ranges, aggs, &hs[i]); ok {
				in.cpe[id] = append(in.cpe[id], x)
			}
		}
	}
}

// cpeHit : le « paquet » d'un service rapproché par CPE, s'il a des failles.
func (in *snapInputs) cpeHit(ranges map[string][]cpeRange, aggs map[PkgKey]*pkgAgg, h *HostService) (cpeHit, bool) {
	if !h.ByCPE() {
		return cpeHit{}, false
	}
	k := cpeKey(h)
	if _, done := in.pvs[k]; !done {
		in.pvs[k] = cpeMatches(ranges, h)
	}
	if len(in.pvs[k]) == 0 {
		return cpeHit{}, false
	}
	if aggs[k] == nil {
		aggs[k] = &pkgAgg{}
	}
	return cpeHit{key: k, agg: aggs[k], svc: h}, true
}

// cpeMatches : les failles qui touchent la version d'un service, une fois par faille (un produit
// a parfois deux CPE : f5:nginx et nginx:nginx).
func cpeMatches(ranges map[string][]cpeRange, h *HostService) []pvRow {
	p, _ := services.Lookup(h.Name)
	byCVE := map[string][]intel.CPERange{}
	seen := map[string]time.Time{}
	var order []string
	for _, c := range p.CPE {
		for _, x := range ranges[c] {
			if _, ok := byCVE[x.cve]; !ok {
				order = append(order, x.cve)
				seen[x.cve] = x.firstSeen
			}
			byCVE[x.cve] = append(byCVE[x.cve], x.r)
			if x.firstSeen.Before(seen[x.cve]) {
				seen[x.cve] = x.firstSeen
			}
		}
	}
	var out []pvRow
	for _, cve := range order {
		if ok, fixed := intel.Affects(byCVE[cve], h.Version); ok {
			out = append(out, pvRow{vuln: cve, fixed: fixed, firstSeen: seen[cve]})
		}
	}
	return out
}

// cpeFindings ajoute les constats des services d'une cible rapprochés par CPE. Une faille déjà
// relevée sur la cible par OSV (même identifiant ou même CVE) ne l'est pas deux fois.
func (as *assembly) cpeFindings(targetID string, ft, ftPublic *FindingTarget, from int, tTriage map[string]triageRow) {
	hits := as.in.cpe[targetID]
	if len(hits) == 0 {
		return
	}
	known := as.knownVulns(from)
	if ftPublic == nil && !ft.Exposed {
		ftPublic = &FindingTarget{}
		*ftPublic = *ft
		ftPublic.Exposed = true
	}
	for _, x := range hits {
		pft := ft
		if x.svc.exposedSure() && !ft.Exposed {
			pft = ftPublic
		}
		tr := pkgTraits{listening: x.svc.Listening(), service: x.svc.sourceReach(), cpe: true}
		for _, pv := range as.in.pvs[x.key] {
			if !known[pv.vuln] {
				as.add(pft, x.agg, x.key, pv, tTriage, tr)
			}
		}
	}
}

// knownVulns : les failles (identifiants et CVE) des constats ajoutés depuis l'index from.
func (as *assembly) knownVulns(from int) map[string]bool {
	known := map[string]bool{}
	for i := from; i < len(as.all); i++ {
		known[as.all[i].VulnID] = true
		for _, c := range as.all[i].CVEs {
			known[c] = true
		}
	}
	return known
}
