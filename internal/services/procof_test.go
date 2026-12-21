package services

import "testing"

// Les services d'un conteneur invité se lisent dans le /proc de l'hôte : les processus de
// l'espace de montage de son init, et les sockets de l'espace réseau de cet init. Ni ceux de
// l'hôte ne lui sont prêtés, ni les siens à l'hôte.
func TestReadProcOfGuest(t *testing.T) {
	const guestNS = "mnt:[4026532500]"
	const hostPID, guestPID = "pid:[4026531836]", "pid:[4026532600]"
	f := newFakeProc(t)
	f.link("1/ns/pid", hostPID)
	f.proc("200", "redis-server", "/usr/bin/redis-server", hostNS, "1002") // celui de l'hôte, 127.0.0.1:6379
	f.link("200/ns/pid", hostPID)
	f.write("4242/comm", "systemd\n")
	f.link("4242/ns/mnt", guestNS)
	f.link("4242/ns/pid", guestPID)
	f.write("4242/net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9001 1 0000000000000000 100 0 0 10 0
`)
	f.proc("4300", "sshd", "/usr/sbin/sshd", guestNS, "9001") // celui de l'invité, 0.0.0.0:22
	f.link("4300/ns/pid", guestPID)

	guest, ok := ReadProcOf(f.root, "4242", f.root)
	if !ok || len(guest) != 1 || guest[0].Name != "sshd" || len(guest[0].Listen) != 1 || guest[0].Listen[0] != "0.0.0.0:22" || !guest[0].Host {
		t.Fatalf("processus de l'invité : %+v %v", guest, ok)
	}
	host, ok := ReadProc(f.root)
	if !ok || len(host) != 1 || host[0].Name != "redis-server" {
		t.Fatalf("processus de l'hôte : %+v %v", host, ok)
	}
	if _, ok := ReadProcOf(f.root, "9999", f.root); ok {
		t.Error("init absent : processus tenus pour lisibles")
	}
}
