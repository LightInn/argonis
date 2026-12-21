package intel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNVDScore(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cveId") != "CVE-2026-1" || r.Header.Get("apiKey") != "k" {
			t.Errorf("requête : %s %v", r.URL, r.Header)
		}
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2026-1","metrics":{
			"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5.0,"baseSeverity":"MEDIUM"}},
			                 {"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}],
			"cvssMetricV2":[{"type":"Primary","cvssData":{"baseScore":7.5},"baseSeverity":"HIGH"}]}}}]}`))
	}))
	defer srv.Close()
	n := NewNVD(srv.URL, "k", "test")
	got, err := n.Score(context.Background(), "CVE-2026-1")
	if err != nil || got.Score != 9.8 || got.Severity != "CRITICAL" || got.Vector != "CVSS:3.1/AV:N" {
		t.Fatalf("%+v %v", got, err)
	}
	if n.Batch() != 40 || NewNVD("", "", "t").Batch() != 5 {
		t.Error("taille de lot")
	}
}

// Le débit limité (HTTP 429) se reconnaît : le collecteur n'en fait pas un avertissement.
func TestNVDRateLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer srv.Close()
	if _, err := NewNVD(srv.URL, "", "test").Score(context.Background(), "CVE-2026-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("429 non reconnu : %v", err)
	}
}
