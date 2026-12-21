package services

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Le programme de chaque port : un service de la machine avec son unité, un conteneur Docker en
// réseau hôte (son identifiant), le processus d'un pod (son uid), et UDP comme TCP.
func TestReadPortProcesses(t *testing.T) {
	h := newListenHost(t)
	sshd := h.exe("sshd")
	h.proc("100", "sshd", sshd, hostNS, "3001")
	h.write("100/cgroup", "0::/system.slice/ssh.service\n")
	h.proc("101", "sshd", sshd, hostNS, "3001") // un second processus du même service : une fois
	h.write("101/cgroup", "0::/system.slice/ssh.service\n")
	id := strings.Repeat("ab", 32)
	img := filepath.Join(h.bin, "redis-server")
	if err := os.WriteFile(img, []byte("image"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.proc("200", "redis-server", img, "mnt:[4026532200]", "3002")
	h.link("200/ns/pid", "pid:[4026532201]")
	h.link("1/ns/pid", "pid:[4026531836]")
	h.write("200/cgroup", "0::/system.slice/docker-"+id+".scope\n")
	h.proc("300", "chronyd", img, "mnt:[4026532300]", "3003")
	h.link("300/ns/pid", "pid:[4026532301]")
	h.write("300/cgroup", "0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod0f1e2d3c_4b5a_6978_8a9b_0c1d2e3f4a5b.slice/cri-containerd-"+id+".scope\n")

	got, ok := ReadPortProcessesOf(filepath.Join(h.root, "proc"), "", h.root)
	if !ok {
		t.Fatal("faux /proc illisible")
	}
	want := map[string][]PortProcess{
		"0.0.0.0:22":     {{Name: "sshd", Exe: sshd, Unit: "ssh.service", Host: true}},
		"127.0.0.1:5432": {{Name: "redis-server", Exe: img, Container: id}},
		"udp/0.0.0.0:123": {{
			Name: "chronyd", Exe: img, Container: id, PodUID: "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b",
		}},
	}
	for addr, w := range want {
		if !slices.Equal(got[addr], w) {
			t.Errorf("%s : %+v, attendu %+v", addr, got[addr], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("sockets : %v", got)
	}
	if _, ok := ReadPortProcessesOf(filepath.Join(t.TempDir(), "proc"), "", t.TempDir()); ok {
		t.Error("/proc absent lu comme lisible")
	}
}

// Les formes de cgroup des moteurs : Docker (systemd ou cgroupfs), containerd et CRI-O sous
// Kubernetes, k3s en cgroupfs.
func TestContainerOf(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	uid := "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
	for cg, want := range map[string][2]string{
		"0::/system.slice/docker-" + id + ".scope": {id, ""},
		"0::/docker/" + id:                         {id, ""},
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice/cri-containerd-" + id + ".scope": {id, uid},
		"0::/kubepods.slice/kubepods-pod" + strings.ReplaceAll(uid, "-", "_") + ".slice/crio-" + id + ".scope":                                              {id, uid},
		"0::/kubepods/besteffort/pod" + uid + "/" + id:   {id, uid},
		"0::/user.slice/user-1000.slice/session-3.scope": {"", ""},
		"12:pids:/docker/" + id + "\n0::/":               {"", ""},
	} {
		if gotID, gotPod := containerOf(cg); gotID != want[0] || gotPod != want[1] {
			t.Errorf("%s : %q %q", cg, gotID, gotPod)
		}
	}
}

// L'unité d'un processus se lit telle quelle dans son cgroup, instance comprise ; une unité
// utilisateur garde l'UID de son compte : elle peut porter le nom d'une unité du système.
func TestCgroupUnit(t *testing.T) {
	for cg, want := range map[string][2]string{
		"0::/system.slice/nginx.service":                                         {"nginx.service", ""},
		"0::/system.slice/system-getty.slice/getty@tty1.service":                 {"getty@tty1.service", ""},
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/ssh.service": {"ssh.service", "1000"},
		"0::/user.slice/user-1000.slice/session-3.scope":                         {"", ""},
		"0::/init.scope": {"", ""},
	} {
		if unit, uid := cgroupUnit(cg); unit != want[0] || uid != want[1] {
			t.Errorf("%s : %q %q", cg, unit, uid)
		}
	}
}
