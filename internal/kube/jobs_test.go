package kube

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// jobPod : un pod de Job, rattaché à son CronJob ou non.
func jobPod(name, job, phase, created, image string) map[string]any {
	state := map[string]any{"terminated": map[string]any{}}
	if phase == "Running" {
		state = map[string]any{"running": map[string]any{}}
	}
	return map[string]any{
		"metadata": map[string]any{
			"name": name, "namespace": "prod", "creationTimestamp": created,
			"ownerReferences": []map[string]string{{"kind": "Job", "name": job}},
		},
		"spec": map[string]any{"containers": []map[string]string{{"name": "sauvegarde", "image": "ghcr.io/me/sauvegarde:" + image}}},
		"status": map[string]any{"phase": phase, "containerStatuses": []map[string]any{{
			"name": "sauvegarde", "imageID": "ghcr.io/me/sauvegarde@sha256:" + image, "containerID": "containerd://" + name, "state": state,
		}}},
	}
}

func podsMux(pods ...map[string]any) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/pods", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"items": pods})
	})
	return mux
}

// Un Job fini ne fait pas de cible ; un CronJob en garde une entre deux exécutions, avec
// l'image de sa dernière exécution, sans processus à rapprocher.
func TestFinishedJobs(t *testing.T) {
	c := kubeTest(t, podsMux(
		jobPod("migration-abcde", "migration", "Succeeded", "2026-12-01T10:00:00Z", "aaa"),
		jobPod("sauvegarde-29000000-aaaaa", "sauvegarde-29000000", "Succeeded", "2026-12-19T02:00:00Z", "old"),
		jobPod("sauvegarde-29000060-bbbbb", "sauvegarde-29000060", "Failed", "2026-12-20T02:00:00Z", "new"),
	))
	cs, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 {
		t.Fatalf("seul le CronJob reste : %+v", cs)
	}
	got := cs[0]
	if got.Name != "prod/sauvegarde" || got.State != StateScheduled || got.ImageID != "sha256:new" || len(got.RuntimeIDs) != 0 {
		t.Fatalf("cible du CronJob : %+v", got)
	}
	if got.Labels[WorkloadLabel] != "CronJob/sauvegarde" {
		t.Errorf("charge de travail : %q", got.Labels[WorkloadLabel])
	}
}

// Une exécution en cours l'emporte : même cible, état et processus du pod qui tourne.
func TestRunningCronJobWins(t *testing.T) {
	c := kubeTest(t, podsMux(
		jobPod("sauvegarde-29000060-bbbbb", "sauvegarde-29000060", "Succeeded", "2026-12-20T02:00:00Z", "old"),
		jobPod("sauvegarde-29000120-ccccc", "sauvegarde-29000120", "Running", "2026-12-20T03:00:00Z", "new"),
	))
	cs, err := c.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].State != "running" || cs[0].ImageID != "sha256:new" || len(cs[0].RuntimeIDs) != 1 {
		t.Fatalf("exécution en cours : %+v", cs)
	}
}
