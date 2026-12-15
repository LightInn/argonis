package impact

import "testing"

func TestClassify(t *testing.T) {
	cases := []struct {
		id, summary, details string
		want                 Tag
	}{
		{"CVE-1", "Remote code execution in foo", "", RCE},
		{"GHSA-x", "Command injection in bar", "", RCE},
		{"CVE-2", "SQL injection in login", "", DB},
		{"CVE-3", "Authentication bypass in admin API", "", Takeover},
		{"CVE-4", "Privilege escalation via setuid", "", Takeover},
		{"CVE-5", "Cross-site scripting in comments", "", Client},
		{"MAL-2025-1", "Malicious code in left-pad2", "", Client},
		{"CVE-6", "Information disclosure in headers", "", Leak},
		{"CVE-7", "Path traversal in archive extraction", "", Leak},
		{"CVE-8", "Heap buffer overflow in parser", "", Corruption},
		{"CVE-9", "Denial of service via crafted request", "", Blackout},
		{"CVE-10", "Panic on malformed input", "", Blackout},
		{"CVE-11", "Something vague", "", Other},
		{"CVE-12", "Issue in handler", "An attacker can achieve remote code execution through the endpoint.", RCE},
		// Le résumé l'emporte sur la description.
		{"CVE-13", "Denial of service in parser", "this is not remote code execution", Blackout},
	}
	for _, c := range cases {
		if got := Classify(c.id, c.summary, c.details); got != c.want {
			t.Errorf("%s %q : %s, attendu %s", c.id, c.summary, got.Code, c.want.Code)
		}
	}
}

func TestStatus(t *testing.T) {
	if Status(nil, "") != StatusAlert {
		t.Error("sans CVE ni correctif : alerte")
	}
	if Status([]string{"CVE-1"}, "") != StatusOpen {
		t.Error("CVE sans correctif : ouverte")
	}
	if Status([]string{"CVE-1"}, "1.2.3") != StatusPatched || Status(nil, "1.2.3") != StatusPatched {
		t.Error("correctif disponible : patchée")
	}
}
