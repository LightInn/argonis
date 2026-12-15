package feeds

import (
	"strings"
	"testing"
)

func TestParseRSSAndAtom(t *testing.T) {
	rss := `<?xml version="1.0"?><rss version="2.0"><channel><title>oss-sec</title>
<item><title>CVE request: libxml2 heap overflow</title><link>https://seclists.org/oss-sec/2026/q4/1</link>
<description>&lt;p&gt;A flaw in &lt;b&gt;libxml2&lt;/b&gt; 2.13 &amp;amp; earlier…&lt;/p&gt;</description>
<pubDate>Mon, 14 Dec 2026 10:00:00 +0000</pubDate></item></channel></rss>`
	items, err := Parse(strings.NewReader(rss))
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	it := items[0]
	if it.ID != it.Link || !strings.Contains(it.Summary, "libxml2 2.13") || strings.Contains(it.Summary, "<") || it.Published.Day() != 14 {
		t.Errorf("RSS : %+v", it)
	}
	atom := `<feed xmlns="http://www.w3.org/2005/Atom"><entry><id>urn:1</id><title>Next.js middleware bypass</title>
<link rel="alternate" href="https://exemple.org/a"/><summary>Upgrade next now.</summary><updated>2026-12-01T00:00:00Z</updated></entry></feed>`
	items, err = Parse(strings.NewReader(atom))
	if err != nil || len(items) != 1 || items[0].Link != "https://exemple.org/a" || items[0].ID != "urn:1" || items[0].Published.IsZero() {
		t.Fatalf("Atom : %+v %v", items, err)
	}
}

func TestMatch(t *testing.T) {
	names := map[string]bool{"xml2": true, "next": true, "lodash": true, "core": true, "openssl": true}
	got := Match(Item{Title: "OpenSSL: new release fixes CVE", Summary: "Also lodash.js and libxml2 core"}, names)
	want := "openssl lodash xml2"
	if strings.Join(got, " ") != want {
		t.Errorf("%v, attendu %s", got, want)
	}
}
