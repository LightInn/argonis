package main

import "testing"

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
