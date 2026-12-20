package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Extrait réel du suivi de Debian (champs utiles), complété d'un cas par décision.
const trackerSample = `{
 "qemu": {
  "CVE-2022-36648": {"description": "The hardware emulation in the of_dpa_cmd_add_l2_flood of rocker device model in QEMU...", "debianbug": 1052670, "scope": "local",
   "releases": {
    "bookworm": {"status": "open", "repositories": {"bookworm": "1:7.2+dfsg-7+deb12u18"}, "urgency": "unimportant"},
    "trixie": {"status": "open", "repositories": {"trixie": "1:10.0.13+ds-0+deb13u1"}, "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": "ignored"}
   }},
  "TEMP-0000000-ABCDEF": {"releases": {"trixie": {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": ""}}}
 },
 "binutils": {
  "CVE-2025-1000": {"releases": {"trixie": {"status": "open", "repositories": {"trixie": "2.44-3"}, "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": ""}}},
  "CVE-2025-1001": {"releases": {"trixie": {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue; will be fixed via point release", "nodsa_reason": "postponed"}}},
  "CVE-2025-1002": {"releases": {"trixie": {"status": "resolved", "fixed_version": "2.44-4", "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": ""}}},
  "CVE-2025-1003": {"releases": {"trixie": {"status": "open", "urgency": "low"}}},
  "CVE-2025-1004": {"releases": {"bullseye": {"status": "open", "urgency": "end-of-life"}, "trixie": {"status": "open", "urgency": "end-of-life"}}}
 },
 "linux": {"CVE-2025-2000": {"description": "x", "releases": {"sid": {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": "ignored", "next_point_update": true}}}}
}`

func TestParseDebianTracker(t *testing.T) {
	got, err := ParseDebianTracker(strings.NewReader(trackerSample), []string{"Debian:13", "npm"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, s := range got {
		lines = append(lines, s.Ecosystem+" "+s.Source+" "+s.CVE+" "+s.Status+" "+s.Note)
	}
	want := []string{
		"Debian:13 qemu CVE-2022-36648 ignored Minor issue",
		"Debian:13 binutils CVE-2025-1000 no-dsa Minor issue",
		"Debian:13 binutils CVE-2025-1001 postponed Minor issue; will be fixed via point release",
		"Debian:13 binutils CVE-2025-1004 end-of-life ",
	}
	if !slices.Equal(lines, want) {
		t.Errorf("décisions :\n%s\nattendu :\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if _, err := ParseDebianTracker(strings.NewReader(`{"qemu": [}`), []string{"Debian:13"}); err == nil {
		t.Error("JSON invalide accepté")
	}
}

func TestDebianTrackerHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/absent" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(trackerSample))
	}))
	defer srv.Close()
	got, err := NewDebianTracker(srv.URL, "test").Statuses(context.Background(), []string{"Debian:13"})
	if err != nil || len(got) != 4 {
		t.Fatalf("%d décisions, %v", len(got), err)
	}
	if _, err := NewDebianTracker(srv.URL+"/absent", "test").Statuses(context.Background(), []string{"Debian:13"}); err == nil {
		t.Error("HTTP 404 accepté")
	}
}
