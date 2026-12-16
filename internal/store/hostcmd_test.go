package store

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestParseHostCommands(t *testing.T) {
	got := ParseHostCommands("# note\ninfra=./cli.sh host upgrade\n*=ansible-playbook x.yaml -e a=b\nsansegal\n=vide\ncible=\n  dev =  echo 'a'  \n")
	want := map[string]string{"infra": "./cli.sh host upgrade", "*": "ansible-playbook x.yaml -e a=b", "dev": "echo 'a'"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(ParseHostCommands("")) != 0 {
		t.Fatal("une chaîne vide ne donne aucune commande")
	}
}

// Deux hôtes Ubuntu avec une faille corrigeable : la commande vient du réglage quand il en
// existe une pour la cible (ou « * »), sinon c'est apt, comme avant.
func TestHostActionUsesConfiguredCommand(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	for _, h := range []string{"vps1", "vps2"} {
		must(t, st.ReplacePackages(ctx, "host:"+h, []Pkg{{Ecosystem: "Ubuntu:24.04", Name: "sudo", Version: "1.9"}}, ""))
		must(t, st.SyncTargets(ctx, h, []Target{{ID: h + "/host", Kind: "host", Name: h, Source: "host:" + h}}, ""))
	}
	must(t, st.UpsertVuln(ctx, Vuln{ID: "USN-sudo", Severity: "HIGH", Score: 7.8}))
	must(t, st.SetPackageVulns(ctx, PkgKey{"Ubuntu:24.04", "sudo", "1.9"}, []PkgVuln{{VulnID: "USN-sudo", Fixed: "1.9.1"}}))

	cmds := func() map[string]Action {
		plan, err := st.Actions(ctx, "", "")
		must(t, err)
		by := map[string]Action{}
		for _, a := range plan.Actions {
			if a.Kind == ActHost {
				by[a.Targets[0].Name] = a
			}
		}
		return by
	}
	apt := "sudo apt update && sudo apt upgrade -y"
	if by := cmds(); by["vps1"].Command != apt || by["vps2"].Command != apt {
		t.Fatalf("sans réglage : %q / %q", by["vps1"].Command, by["vps2"].Command)
	}

	must(t, st.SetMeta(ctx, "settings", `{"host.update_commands":"vps1=./cli.sh host upgrade"}`))
	by := cmds()
	if by["vps1"].Command != "./cli.sh host upgrade" {
		t.Fatalf("vps1 : %q", by["vps1"].Command)
	}
	if strings.Contains(strings.Join(by["vps1"].Steps, " "), "Se connecter à") {
		t.Fatalf("les étapes ne doivent plus dire de se connecter : %v", by["vps1"].Steps)
	}
	if by["vps2"].Command != apt {
		t.Fatalf("vps2 non listé doit rester sur apt : %q", by["vps2"].Command)
	}

	must(t, st.SetMeta(ctx, "settings", `{"host.update_commands":"vps1=./cli.sh host upgrade\n*=ansible-playbook all.yaml"}`))
	by = cmds()
	if by["vps1"].Command != "./cli.sh host upgrade" || by["vps2"].Command != "ansible-playbook all.yaml" {
		t.Fatalf("« * » : %q / %q", by["vps1"].Command, by["vps2"].Command)
	}
}
