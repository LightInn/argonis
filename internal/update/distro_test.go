package update

import (
	"strings"
	"testing"
)

func TestParseChannels(t *testing.T) {
	ch, err := parseChannels(strings.NewReader(`{"data":[
		{"id":"stable","latest":"v1.37.4+k3s1"},{"id":"latest","latest":"v1.37.4+k3s1"},
		{"id":"testing","latest":"v1.18.2-rc3+k3s1"},{"id":"v1.35","latest":"v1.35.12+k3s1"},
		{"id":"v1.35-testing","latest":"v1.35.13-rc1+k3s1"},{"id":"v1.16-testing","latest":null}]}`))
	if err != nil || ch.Stable != "v1.37.4+k3s1" || len(ch.Branches) != 1 || ch.Branches["1.35"] != "v1.35.12+k3s1" {
		t.Fatalf("%+v %v", ch, err)
	}
	if _, err := parseChannels(strings.NewReader(`{"data":[]}`)); err == nil {
		t.Fatal("réponse vide acceptée")
	}
	if _, err := parseChannels(strings.NewReader(`<html>`)); err == nil {
		t.Fatal("réponse illisible acceptée")
	}
}
