package main

import (
	"os"
	"testing"
)

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8484": true, "[::1]:8484": true, "localhost:8484": true,
		":8484": false, "0.0.0.0:8484": false, "100.64.0.3:8484": false, "garbage": false,
	} {
		if got := isLoopback(addr); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

func TestLoadEnvFile(t *testing.T) {
	p := t.TempDir() + "/a.env"
	if err := os.WriteFile(p, []byte("# commentaire\nARGONIS_T1=un\nARGONIS_T2=\"deux\"\n\nARGONIS_T3=trois\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGONIS_T3", "déjà")
	t.Setenv("ARGONIS_T1", "")
	os.Unsetenv("ARGONIS_T1")
	t.Setenv("ARGONIS_T2", "")
	os.Unsetenv("ARGONIS_T2")
	loadEnvFile(p)
	if os.Getenv("ARGONIS_T1") != "un" || os.Getenv("ARGONIS_T2") != "deux" || os.Getenv("ARGONIS_T3") != "déjà" {
		t.Fatal(os.Getenv("ARGONIS_T1"), os.Getenv("ARGONIS_T2"), os.Getenv("ARGONIS_T3"))
	}
}
