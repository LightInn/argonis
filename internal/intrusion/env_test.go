package intrusion

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEnvReadBounded(t *testing.T) {
	r := NewMemReader(map[string]string{"/big": strings.Repeat("x", MaxFile+1)})
	e := NewEnv(r, nil, nil)
	if _, err := e.Read(context.Background(), "/big"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, attendu ErrTooLarge", err)
	}
	if _, b := e.Counters(); b > MaxFile+1 {
		t.Fatalf("%d octets comptés, plafond %d", b, MaxFile+1)
	}
}

func TestEnvFingerprintIncremental(t *testing.T) {
	r := NewMemReader(map[string]string{"/etc/sudoers": "root ALL=(ALL) ALL\n"})
	mt := time.Unix(1_700_000_000, 0)
	r.SetMod("/etc/sudoers", mt)
	e := NewEnv(r, nil, nil)
	fp, info, err := e.Fingerprint(context.Background(), "/etc/sudoers")
	if err != nil || !strings.HasPrefix(fp, "sha256:") {
		t.Fatalf("fp=%q err=%v", fp, err)
	}
	if len(r.Reads) != 1 {
		t.Fatalf("lectures = %d, attendu 1", len(r.Reads))
	}
	cache := FileCache{"/etc/sudoers": {Fingerprint: fp, Size: info.Size, ModTime: mt}}
	r.Reads = nil
	e2 := NewEnv(r, cache, nil)
	fp2, _, err := e2.Fingerprint(context.Background(), "/etc/sudoers")
	if err != nil || fp2 != fp || len(r.Reads) != 0 {
		t.Fatalf("fichier inchangé relu : fp2=%q reads=%v err=%v", fp2, r.Reads, err)
	}
	r.SetMod("/etc/sudoers", mt.Add(time.Hour))
	if _, _, err := e2.Fingerprint(context.Background(), "/etc/sudoers"); err != nil || len(r.Reads) != 1 {
		t.Fatalf("date changée : doit relire (reads=%v err=%v)", r.Reads, err)
	}
}

func TestEnvFingerprintUnknownModTimeAlwaysReads(t *testing.T) {
	r := NewMemReader(map[string]string{"/f": "abc"})
	cache := FileCache{"/f": {Fingerprint: "sha256:old", Size: 3}}
	e := NewEnv(r, cache, nil)
	fp, _, err := e.Fingerprint(context.Background(), "/f")
	if err != nil || fp == "sha256:old" || len(r.Reads) != 1 {
		t.Fatalf("date inconnue : doit relire (fp=%q reads=%v err=%v)", fp, r.Reads, err)
	}
}

func TestEnvTailFallback(t *testing.T) {
	r := NewMemReader(map[string]string{
		"/var/log/small": "a\nb\n",
		"/var/log/big":   strings.Repeat("x", MaxFile+10),
	})
	e := NewEnv(r, nil, nil)
	b, err := e.Tail(context.Background(), "/var/log/small")
	if err != nil || string(b) != "a\nb\n" {
		t.Fatalf("b=%q err=%v", b, err)
	}
	if _, err := e.Tail(context.Background(), "/var/log/big"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, attendu ErrTooLarge", err)
	}
}

func TestEnvListOneLevel(t *testing.T) {
	r := NewMemReader(map[string]string{
		"/etc/cron.d/a":     "x",
		"/etc/cron.d/b":     "y",
		"/etc/cron.d/sub/c": "z",
		"/etc/other":        "w",
	})
	e := NewEnv(r, nil, nil)
	got, err := e.List(context.Background(), "/etc/cron.d")
	if err != nil || strings.Join(got, ",") != "a,b,sub" {
		t.Fatalf("got=%v err=%v", got, err)
	}
}

func TestEnvListRefusesHugeDirectory(t *testing.T) {
	files := map[string]string{}
	for i := 0; i <= MaxEntries; i++ {
		files["/etc/cron.d/f"+strconv.Itoa(i)] = "x"
	}
	if _, err := NewEnv(NewMemReader(files), nil, nil).List(context.Background(), "/etc/cron.d"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v", err)
	}
}
