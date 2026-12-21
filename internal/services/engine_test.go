package services

import (
	"testing"

	"github.com/LightInn/argonis/internal/report"
)

func TestEngine(t *testing.T) {
	proc := func(name string, host bool) Process { return Process{Name: name, Host: host} }
	cases := []struct {
		name   string
		pkgs   []string
		procs  []Process
		procOK bool
		want   string
	}{
		{"k3s, dont son containerd", nil, []Process{proc("containerd", true), proc("k3s-server", true)}, true, EngineKube},
		{"Docker", nil, []Process{proc("dockerd", true), proc("containerd", true)}, true, EngineDocker},
		{"containerd seul", nil, []Process{proc("containerd", true)}, true, EngineContainers},
		{"kubelet d'un autre espace de montage", nil, []Process{proc("kubelet", false)}, true, ""},
		{"/proc lisible : les paquets d'un moteur arrêté ne comptent pas", []string{"docker-ce"}, []Process{proc("postgres", true)}, true, ""},
		// Hors root, l'espace de montage de PID 1 est illisible : aucun processus « de l'hôte ».
		{"aucun processus de l'hôte : les paquets", []string{"docker-ce"}, []Process{proc("dockerd", false), proc("containerd", false)}, true, EngineDocker},
		{"/proc illisible : les paquets", []string{"containerd.io", "docker-ce"}, nil, false, EngineDocker},
		{"/proc illisible : kubelet", []string{"kubelet", "containerd"}, nil, false, EngineKube},
		{"rien", []string{"postgresql-15"}, []Process{proc("postgres", true)}, true, ""},
	}
	for _, c := range cases {
		var pkgs []report.Package
		for _, n := range c.pkgs {
			pkgs = append(pkgs, report.Package{Name: n})
		}
		if got := Engine(pkgs, c.procs, c.procOK); got != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, got, c.want)
		}
	}
	if !ValidEngine("") || !ValidEngine(EngineKube) || ValidEngine("lxc") {
		t.Error("ValidEngine")
	}
	// Un moteur n'est jamais un service : son processus seul ne fait rien apparaître.
	if svcs := Detect(nil, []Process{{PID: 1, Name: "dockerd", Host: true}}, true); len(svcs) != 0 {
		t.Errorf("services : %+v", svcs)
	}
}
