package containers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAdoptDockerIT runs the adoption check against real containers on the
// local docker daemon: LABRAT_DOCKER_IT=<container>[,<container>...]. It
// writes projects under a temp dir, creates check containers and removes
// them; it stops nothing.
func TestAdoptDockerIT(t *testing.T) {
	names := os.Getenv("LABRAT_DOCKER_IT")
	if names == "" {
		t.Skip("set LABRAT_DOCKER_IT to container names to run against local docker")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sh := func(script string) (string, error) {
		out, err := exec.Command("sh", "-c", script).Output()
		return string(out), err
	}
	for _, name := range strings.Split(names, ",") {
		t.Run(name, func(t *testing.T) {
			id, err := sh("docker inspect --format '{{.Id}}' " + name)
			if err != nil {
				t.Fatal(err)
			}
			id = strings.TrimSpace(id)
			project := ProjectName(name)
			dir, err := AdoptDir(base, project)
			if err != nil {
				t.Fatal(err)
			}
			fetch, err := AdoptFetchScript(id, dir)
			if err != nil {
				t.Fatal(err)
			}
			out, err := sh(fetch)
			if err != nil {
				t.Fatalf("fetch: %v", err)
			}
			facts, err := ParseAdoptFacts(out)
			if err != nil {
				t.Fatal(err)
			}
			a, err := MapRun(facts.Container, facts.Image, facts.LogDriver)
			if err != nil {
				t.Fatal(err)
			}
			if len(a.Blockers) > 0 {
				t.Fatalf("blockers: %v", a.Blockers)
			}
			if err := facts.Check(a.ImageID); err != nil {
				t.Fatal(err)
			}
			tgt := AdoptTarget{ID: id, Name: a.Name, Project: project, Dir: dir, JobID: 1, Restart: a.Restart, Running: a.Running}
			yml := ComposeFile(project, a, time.Now())
			check, err := AdoptCheckScript(tgt, yml, EnvFileContent(a.Env))
			if err != nil {
				t.Fatal(err)
			}
			out, err = sh(check)
			if err != nil {
				t.Fatalf("check: %v\n%s", err, yml)
			}
			b, err := MapRun(ParseAdoptCheck(out), facts.Image, facts.LogDriver)
			if err != nil {
				t.Fatal(err)
			}
			if d := Diff(&a.Service, &b.Service); len(d) > 0 {
				t.Errorf("service differs in %v\n%s", d, yml)
			}
			if d := DiffEnv(a.Env, b.Env); len(d) > 0 {
				t.Errorf("env differs in %v", d)
			}
			if fi, err := os.Stat(filepath.Join(dir, AdoptEnvFile)); err == nil && fi.Mode().Perm() != 0o600 {
				t.Errorf("env file mode %v", fi.Mode().Perm())
			}
			if os.Getenv("LABRAT_DOCKER_IT_SWAP") != "" {
				swapThenRollback(t, sh, tgt, a, facts)
				return
			}
			discard, _ := AdoptDiscardScript(tgt)
			if _, err := sh(discard); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("project dir left behind: %v", err)
			}
		})
	}
}

// swapThenRollback parks the original, brings the compose service up,
// compares it and then rolls back: the original ends as it started.
func swapThenRollback(t *testing.T, sh func(string) (string, error), tgt AdoptTarget, a *Adoption, facts AdoptFacts) {
	swap, err := AdoptSwapScript(tgt)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := sh(swap); err != nil {
		t.Fatalf("swap: %v\n%s", err, out)
	}
	insp, _ := InspectScript(tgt.Name)
	out, err := sh(insp)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	b, err := MapRun([]byte(out), facts.Image, facts.LogDriver)
	if err != nil {
		t.Fatal(err)
	}
	if d := Diff(&a.Service, &b.Service); len(d) > 0 {
		t.Errorf("recreated service differs in %v", d)
	}
	if b.ID == tgt.ID {
		t.Error("the compose container is the original")
	}
	rb, _ := AdoptRollbackScript(tgt)
	if out, err := sh(rb); err != nil {
		t.Fatalf("rollback: %v\n%s", err, out)
	}
	got, _ := sh("docker inspect --format '{{.Id}} {{.Name}} {{.HostConfig.RestartPolicy.Name}}' " + tgt.Name)
	want := tgt.ID + " /" + tgt.Name + " " + map[bool]string{true: tgt.Restart, false: "no"}[tgt.Restart != ""]
	if strings.TrimSpace(got) != want {
		t.Errorf("after rollback got %q, want %q", strings.TrimSpace(got), want)
	}
	if _, err := os.Stat(tgt.Dir + ".failed-1"); err != nil {
		t.Errorf("project dir not moved aside: %v", err)
	}
}
