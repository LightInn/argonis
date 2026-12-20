package osv

import (
	"os"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestShortSummary(t *testing.T) {
	cases := []struct{ summary, details, want string }{
		{"Résumé OSV", "Détails.", "Résumé OSV"},
		{"", "Buffer overflow in openssl.", "Buffer overflow in openssl."},
		{"", "Heap overflow in foo 1.2.3 allows code execution. Fixed in 1.2.4.", "Heap overflow in foo 1.2.3 allows code execution."},
		{"", "Some codecs (e.g. FLAC) crash. Second.", "Some codecs (e.g. FLAC) crash."},
		{"", "** DISPUTED ** Integer overflow in bar. NOTE: the vendor disputes this.", "Integer overflow in bar."},
		{"", "  ", ""},
		{"", "No final period", "No final period"},
	}
	for _, c := range cases {
		if got := ShortSummary(c.summary, c.details); got != c.want {
			t.Errorf("ShortSummary(%q, %q) = %q, attendu %q", c.summary, c.details, got, c.want)
		}
	}
}

// Fiche Debian réelle (DEBIAN-CVE-2022-36648) : pas de résumé, une longue première phrase.
func TestShortSummaryDebian(t *testing.T) {
	details := "The hardware emulation in the of_dpa_cmd_add_l2_flood of rocker device model in QEMU, as used in 7.0.0 and earlier, allows remote attackers to crash the host qemu and potentially execute code on the host via execute a malformed program in the guest OS. Note: This has been disputed by multiple third parties as not a valid vulnerability due to the rocker device not falling within the virtualization use case."
	got := ShortSummary("", details)
	if utf8.RuneCountInString(got) > SummaryMax || !strings.HasSuffix(got, "…") || !strings.HasPrefix(got, "The hardware emulation in the of_dpa_cmd_add_l2_flood of rocker device model in QEMU") {
		t.Errorf("résumé : %q", got)
	}
	raw, err := os.ReadFile("testdata/DEBIAN-test.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseVuln(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := ShortSummary(v.GetSummary(), v.GetDetails()); got != "Buffer overflow in openssl." {
		t.Errorf("fiche Debian : %q", got)
	}
}
