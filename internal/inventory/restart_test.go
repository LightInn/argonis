package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Un service qui tourne avec une bibliothèque supprimée du disque est à redémarrer ; un
// conteneur, une session ou un fichier temporaire supprimé ne comptent pas.
func TestStaleServices(t *testing.T) {
	root := t.TempDir()
	procs := map[string][2]string{
		"1":    {"0::/init.scope\n", "7f00-7f01 r-xp 00000000 fd:01 12 /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)\n"},
		"100":  {"0::/system.slice/nginx.service\n", "7f00-7f01 r-xp 00000000 fd:01 12 /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)\n"},
		"101":  {"0::/system.slice/nginx.service\n", "7f00-7f01 r-xp 00000000 fd:01 12 /usr/lib/x86_64-linux-gnu/libssl.so.3\n"},
		"200":  {"0::/system.slice/postgresql@15-main.service\n", "55-56 r-xp 00000000 fd:01 9 /usr/lib/postgresql/15/bin/postgres\n"},
		"300":  {"0::/system.slice/docker-abc.scope\n", "7f00-7f01 r-xp 00000000 fd:01 12 /usr/lib/libz.so.1 (deleted)\n"},
		"400":  {"0::/user.slice/user-1000.slice/session-3.scope\n", "7f00-7f01 r-xp 00000000 fd:01 12 /usr/lib/libz.so.1 (deleted)\n"},
		"500":  {"0::/system.slice/redis-server.service\n", "7f00-7f01 rw-s 00000000 00:01 4 /dev/shm/x (deleted)\n7f-80 rw-p 0 00:00 0 /memfd:jit (deleted)\n"},
		"600":  {"1:name=systemd:/system.slice/ssh.service\n", "55-56 r-xp 00000000 fd:01 9 /usr/sbin/sshd (deleted)\n"},
		"self": {"0::/system.slice/x.service\n", "/usr/lib/a.so (deleted)\n"},
	}
	for pid, c := range procs {
		dir := filepath.Join(root, "proc", pid)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(dir, "cgroup"), []byte(c[0]), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "maps"), []byte(c[1]), 0o644)
	}
	if got, want := StaleServices(root), []string{"nginx.service", "ssh.service"}; !slices.Equal(got, want) {
		t.Errorf("services à redémarrer %v, attendu %v", got, want)
	}
	if got := StaleServices(t.TempDir()); got != nil {
		t.Errorf("sans /proc : %v", got)
	}
}
