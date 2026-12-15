package store

import "testing"

// Valeur de référence partagée avec l'application desktop (docs/api.md).
func TestVerificationCodeReference(t *testing.T) {
	if got := VerificationCode("code", "age1pq1abc"); got != "126 481" {
		t.Fatalf("VerificationCode = %q, attendu \"126 481\"", got)
	}
}
