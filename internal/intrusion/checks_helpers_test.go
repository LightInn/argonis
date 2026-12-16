package intrusion

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// healthy est une machine saine : root, un compte de service verrouillé, un utilisateur.
func healthy() map[string]string {
	return map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n",
		"/etc/shadow": "root:!:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nalice:$6$SECRETHASH$xyzxyz:19000:0:99999:7:::\n",
		"/etc/group":  "root:x:0:\nsudo:x:27:alice\n",
	}
}

func with(base map[string]string, extra map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func runCheck(t *testing.T, c Check, files map[string]string) ([]Observation, error, *MemReader) {
	t.Helper()
	r := NewMemReader(files)
	obs, err := c.Run(context.Background(), NewEnv(r, nil, nil))
	return obs, err, r
}

func mustRun(t *testing.T, c Check, files map[string]string) []Observation {
	t.Helper()
	obs, err, _ := runCheck(t, c, files)
	if err != nil {
		t.Fatalf("%s : %v", c.ID, err)
	}
	for _, o := range obs {
		if o.Check != c.ID {
			t.Fatalf("observation %q : Check = %q, attendu %q", o.Key, o.Check, c.ID)
		}
	}
	return obs
}

func find(obs []Observation, key string) *Observation {
	for i := range obs {
		if obs[i].Key == key {
			return &obs[i]
		}
	}
	return nil
}

func keys(obs []Observation) []string {
	var k []string
	for _, o := range obs {
		k = append(k, o.Key)
	}
	return k
}

// pubKey fabrique une ligne authorized_keys ed25519 valide ; fp est l'empreinte SHA256 attendue.
func pubKey(seed byte, opts, comment string) (line, fp string) {
	var blob []byte
	put := func(b []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(b)))
		blob = append(append(blob, n[:]...), b...)
	}
	put([]byte("ssh-ed25519"))
	put([]byte(strings.Repeat(string([]byte{seed}), 32)))
	sum := sha256.Sum256(blob)
	fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	line = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " " + comment
	if opts != "" {
		line = opts + " " + line
	}
	return line, fp
}

func isUnreadable(err error) bool { return errors.Is(err, ErrUnreadable) }

func nil2ctx() context.Context { return context.Background() }
