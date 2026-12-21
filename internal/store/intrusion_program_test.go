package store

import (
	"context"
	"testing"
	"time"
)

// portObs : un port en écoute et le programme qui l'écoute (l'empreinte reste la clé).
func portObs(key, program string) IntrusionObs {
	return IntrusionObs{Check: "ports", Key: key, Kind: "state", Severity: "haute", Title: "Port " + key, Fingerprint: key, Program: program}
}

// Le programme qui écoute un port suit la machine sans faire d'écart : un redémarrage (programme
// illisible le temps d'un passage), un autre conteneur sur le même port ne signalent rien. Un
// port apparu le nomme, la liste à relire aussi, et l'empreinte de la liste n'en dépend pas.
func TestPortProgramFollowsWithoutSignal(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	ran := ranOK("ports")
	record(t, s, "n1", ran, t0, portObs("tcp:0.0.0.0:22", "sshd, unité ssh.service"), portObs("tcp:0.0.0.0:80", "docker-proxy, conteneur web1 (image nginx:1.27)"))
	pend, err := s.PendingBaseline(ctx, "n1")
	must(t, err)
	if len(pend) != 2 || pend[0].Program != "sshd, unité ssh.service" {
		t.Fatalf("liste à relire : %+v", pend)
	}
	digest := PendingDigest(pend)
	record(t, s, "n1", ran, t0.Add(time.Minute), portObs("tcp:0.0.0.0:22", ""), portObs("tcp:0.0.0.0:80", "docker-proxy, conteneur web1-v2 (image nginx:1.28)"))
	pend, err = s.PendingBaseline(ctx, "n1")
	must(t, err)
	if PendingDigest(pend) != digest || pend[1].Program != "docker-proxy, conteneur web1-v2 (image nginx:1.28)" {
		t.Fatalf("après un nouveau passage : %+v", pend)
	}
	lots := PendingLots(pend)
	if lots[0].Program == "" && lots[1].Program == "" {
		t.Fatalf("lots sans programme : %+v", lots)
	}
	must(t, s.ValidateIntrusionBaseline(ctx, "n1", digest, t0))

	f := record(t, s, "n1", ran, t0.Add(time.Hour), portObs("tcp:0.0.0.0:22", "sshd, unité ssh.service"),
		portObs("tcp:0.0.0.0:80", "nginx, unité nginx.service"), portObs("tcp:0.0.0.0:4444", "nc, exécutable hors paquet : /tmp/.x/nc"))
	if len(f) != 1 || f[0].Key != "tcp:0.0.0.0:4444" || f[0].Program != "nc, exécutable hors paquet : /tmp/.x/nc" {
		t.Fatalf("un seul écart attendu, le port apparu, avec son programme : %+v", f)
	}
	sigs := openSignals(t, s, "n1")
	if len(sigs) != 1 || sigs[0].Program != "nc, exécutable hors paquet : /tmp/.x/nc" {
		t.Fatalf("signaux : %+v", sigs)
	}
	// Le signal suit le programme lu au dernier passage, puis l'emporte dans la référence s'il
	// est accepté.
	record(t, s, "n1", ran, t0.Add(2*time.Hour), portObs("tcp:0.0.0.0:22", "sshd, unité ssh.service"),
		portObs("tcp:0.0.0.0:80", "nginx, unité nginx.service"), portObs("tcp:0.0.0.0:4444", "socat, paquet socat"))
	if sigs = openSignals(t, s, "n1"); len(sigs) != 1 || sigs[0].Program != "socat, paquet socat" {
		t.Fatalf("programme du signal non suivi : %+v", sigs)
	}
	must(t, s.TriageIntrusion(ctx, sigs[0].ID, "accepted", "c'est moi", t0))
	var program string
	must(t, s.db.QueryRowContext(ctx, `SELECT program FROM intrusion_baselines WHERE node='n1' AND key='tcp:0.0.0.0:4444'`).Scan(&program))
	if program != "socat, paquet socat" {
		t.Fatalf("programme dans la référence : %q", program)
	}
	must(t, s.db.QueryRowContext(ctx, `SELECT program FROM intrusion_baselines WHERE node='n1' AND key='tcp:0.0.0.0:80'`).Scan(&program))
	if program != "nginx, unité nginx.service" {
		t.Fatalf("programme d'un port validé non suivi : %q", program)
	}
}
