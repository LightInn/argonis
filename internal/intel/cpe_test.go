package intel

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// serveFile sert une réponse enregistrée du NIST (testdata/*.json.gz) et vérifie la requête.
func serveFile(t *testing.T, path, product string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("virtualMatchString"); got != "cpe:2.3:a:"+product {
			t.Errorf("requête sans version attendue : %q", got)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = f.Close() }()
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(w, z)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// affected : les failles qui touchent cette version, avec leur version corrigée.
func affected(vs []CPEVuln, version string) map[string]string {
	out := map[string]string{}
	for _, v := range vs {
		if ok, fixed := Affects(v.Ranges, version); ok {
			out[v.CVE] = fixed
		}
	}
	return out
}

// Réponses réelles du NIST (décembre 2026, produit entier). Les résultats attendus
// (testdata/want-*.json) ont été calculés à part, par un second programme qui applique les
// mêmes règles ; les cas piégeux sont vérifiés en plus un par un.
func TestProductRecorded(t *testing.T) {
	cases := []struct {
		file, product, version string
		in, out                []string // présentes, absentes
	}{
		{
			"nvd-redis.json.gz", "redis:redis", "7.0.11",
			[]string{"CVE-2023-41053", "CVE-2025-49844"},
			// -2022-0543 : « - » (paquet Debian) et Debian/Ubuntu ; -2022-3734 : Windows ;
			// -2022-33105 : 7.0 exacte ; -2023-31655 : 7.0.10 exacte ; -2022-24735 : préversions 7.0 et < 6.2.7.
			[]string{"CVE-2022-0543", "CVE-2022-3734", "CVE-2022-33105", "CVE-2023-31655", "CVE-2022-24735"},
		},
		{
			"nvd-postgresql.json.gz", "postgresql:postgresql", "15.4",
			[]string{"CVE-2024-0985", "CVE-2024-10979"},
			nil,
		},
		{
			"nvd-mongodb.json.gz", "mongodb:mongodb", "6.0.5",
			[]string{"CVE-2024-1351", "CVE-2024-3374"},
			// -2024-7553 : MongoDB sur Windows (configuration AND).
			[]string{"CVE-2024-7553"},
		},
		{
			// Bornes échappées et marquées de la révision k3s (« 1.26.8\\+k3s1 ») ; la version
			// lue dans le binaire est sans révision. Réponse réelle du NIST (21/12/2026).
			"nvd-k3s.json.gz", "k3s:k3s", "1.26.5",
			[]string{"CVE-2023-32187"},
			nil,
		},
	}
	for _, c := range cases {
		t.Run(c.product, func(t *testing.T) {
			srv := serveFile(t, "testdata/"+c.file, c.product)
			vs, err := NewNVD(srv.URL, "", "test").Product(context.Background(), c.product)
			if err != nil {
				t.Fatal(err)
			}
			got := affected(vs, c.version)
			raw, err := os.ReadFile("testdata/want-" + vendorOf(c.product) + "-" + c.version + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]string
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, want) {
				for id, f := range want {
					if g, ok := got[id]; !ok || g != f {
						t.Errorf("%s : attendu %q, obtenu %q (présent %v)", id, f, g, ok)
					}
				}
				for id := range got {
					if _, ok := want[id]; !ok {
						t.Errorf("%s : de trop", id)
					}
				}
			}
			for _, id := range c.in {
				if _, ok := got[id]; !ok {
					t.Errorf("%s manque", id)
				}
			}
			for _, id := range c.out {
				if _, ok := got[id]; ok {
					t.Errorf("%s ne touche pas %s", id, c.version)
				}
			}
		})
	}
}

func vendorOf(product string) string {
	for i := range product {
		if product[i] == ':' {
			return product[:i]
		}
	}
	return product
}

// Les pages se suivent jusqu'au total annoncé, au rythme permis.
func TestProductPages(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		id := "CVE-2026-" + strconv.Itoa(start+1)
		_, _ = w.Write([]byte(`{"totalResults":3,"vulnerabilities":[{"cve":{"id":"` + id + `","published":"2026-01-02T03:04:05.000",
			"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:x:y:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"}]}]}]}}]}`))
	}))
	defer srv.Close()
	n := NewNVD(srv.URL, "", "test")
	n.window = 50 * time.Millisecond
	start := time.Now()
	vs, err := n.Product(context.Background(), "x:y")
	if err != nil || len(vs) != 3 || calls != 3 || vs[2].CVE != "CVE-2026-3" || vs[0].Published.Year() != 2026 {
		t.Fatalf("%d appels, %+v, %v", calls, vs, err)
	}
	// Six requêtes de plus : la fenêtre de 5 en impose une attente.
	for range 6 {
		if err := n.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if time.Since(start) < 50*time.Millisecond {
		t.Error("le rythme n'est pas respecté")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 10 {
		if err := n.wait(ctx); err != nil {
			return
		}
	}
	t.Error("l'attente ignore l'annulation")
}

func TestCPERange(t *testing.T) {
	cases := []struct {
		r       CPERange
		v       string
		ok      bool
		fixed   string
		comment string
	}{
		{CPERange{StartIncl: "7.0.0", EndExcl: "7.0.14"}, "7.0.11", true, "7.0.14", "dans la plage"},
		{CPERange{StartIncl: "7.0.0", EndExcl: "7.0.14"}, "7.0.14", false, "", "borne haute exclue"},
		{CPERange{StartIncl: "7.0.0", EndExcl: "7.0.14"}, "6.2.9", false, "", "avant la plage"},
		{CPERange{EndIncl: "7.0.11"}, "7.0.11", true, "", "borne haute incluse : pas de correctif connu"},
		{CPERange{StartExcl: "7.0"}, "7.0.0", false, "", "7.0 = 7.0.0"},
		{CPERange{Exact: "7.0"}, "7.0.11", false, "", "version exacte différente"},
		{CPERange{Exact: "7.0.11"}, "7.0.11", true, "", "version exacte"},
		{CPERange{EndExcl: "9.3p2"}, "9.2", false, "", "borne non numérique : rien n'est conclu"},
		{CPERange{EndExcl: "15.10"}, "15.9", true, "15.10", "comparaison numérique, pas lexicale"},
		{CPERange{}, "1.0", false, "", "plage sans borne"},
	}
	for _, c := range cases {
		ok, fixed := c.r.Match(c.v)
		if ok != c.ok || fixed != c.fixed {
			t.Errorf("%s : %v %q", c.comment, ok, fixed)
		}
	}
	// Révisions k3s : comparées entre elles ; une seule marque ne départage pas (semver).
	for _, c := range []struct {
		v  string
		ok bool
	}{
		{"1.27.14+k3s1", true},
		{"1.27.15+k3s1", true},
		{"1.27.15+k3s2", false},
		{"1.27.15+k3s3", false},
		{"1.27.15", false},
		{"1.33.1+k3s1", false},
		{"1.27.15+rke2r1", false},
	} {
		if ok, fixed := (CPERange{StartIncl: "1.27.0", EndExcl: "1.27.15+k3s2"}).Match(c.v); ok != c.ok || (ok && fixed != "1.27.15+k3s2") {
			t.Errorf("k3s %s : %v %q", c.v, ok, fixed)
		}
	}
	ok, fixed := Affects([]CPERange{{StartIncl: "6.0", EndExcl: "6.0.14"}, {EndExcl: "7.0.6"}}, "6.0.5")
	if !ok || fixed != "7.0.6" {
		t.Errorf("deux plages : %v %q", ok, fixed)
	}
	ok, fixed = Affects([]CPERange{{EndExcl: "6.0.14"}, {Exact: "6.0.5"}}, "6.0.5")
	if !ok || fixed != "" {
		t.Errorf("une plage sans correctif : %v %q", ok, fixed)
	}
	if c, ok := CompareVersions("1.10", "1.9"); !ok || c != 1 || !slices.Equal([]int{1, 2}, mustParts("1.2")) {
		t.Error("comparaison")
	}
}

func mustParts(v string) []int {
	p, _ := numParts(v)
	return p
}
