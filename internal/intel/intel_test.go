package intel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestKEVAndEPSS(t *testing.T) {
	var batches []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			fmt.Fprint(w, `{"vulnerabilities":[
				{"cveID":"CVE-2026-1","vulnerabilityName":"X","dateAdded":"2026-12-01","dueDate":"2026-12-22","knownRansomwareCampaignUse":"Known"},
				{"cveID":"CVE-2026-2","knownRansomwareCampaignUse":"Unknown"},
				{"cveID":"pas-une-cve"}]}`)
		case "/epss":
			cves := strings.Split(r.URL.Query().Get("cve"), ",")
			batches = append(batches, len(cves))
			var items []string
			for _, c := range cves {
				if c == "CVE-2026-2" {
					items = append(items, `{"cve":"CVE-2026-2","epss":"0.42","percentile":"0.97","date":"2026-12-14"}`)
				}
			}
			fmt.Fprintf(w, `{"status":"OK","data":[%s]}`, strings.Join(items, ","))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(srv.URL+"/kev.json", srv.URL+"/epss", "test")
	kev, err := c.KEVCatalog(context.Background())
	if err != nil || len(kev) != 2 || !kev[0].Ransomware || kev[1].Ransomware {
		t.Fatalf("KEV : %+v, %v", kev, err)
	}
	cves := []string{"CVE-2026-2"}
	for i := 0; i < 230; i++ {
		cves = append(cves, fmt.Sprintf("CVE-2025-%d", 10000+i))
	}
	scores, err := c.Scores(context.Background(), cves)
	if err != nil || len(scores) != 1 || scores[0].Score != 0.42 {
		t.Fatalf("EPSS : %+v, %v", scores, err)
	}
	if fmt.Sprint(batches) != "[100 100 31]" {
		t.Errorf("lots EPSS : %v", batches)
	}
	if _, err := New(srv.URL+"/absent", "", "test").KEVCatalog(context.Background()); err == nil {
		t.Error("404 accepté")
	}
}
