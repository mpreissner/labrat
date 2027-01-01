package patch

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/store"
)

const lrtID = "5f6b82ce7a420b932edc009fa3cab526cc9647ad09ce88be4d71ceedbb4c0008"
const lrtImg = "sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"

// adoptEnv adds the lrt-host fixture, a stopped docker run container, to
// the container test host and answers the conversion scripts.
type adoptEnv struct {
	*containerEnv
	ctr, img string
	check    string // the check container's inspect output
	swapExit int
}

func newAdoptEnv(t *testing.T) *adoptEnv {
	t.Helper()
	e := newContainerEnv(t)
	ctr, err := os.ReadFile("../containers/testdata/adopt/host.json")
	if err != nil {
		t.Fatal(err)
	}
	img, err := os.ReadFile("../containers/testdata/adopt/img.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.PutContainers(context.Background(), e.scan, []store.Container{
		{ID: lrtID, Name: "lrt-host", ImageRef: "debian:bookworm-slim", ImageID: lrtImg, State: "exited", Runtime: "docker"},
	}); err != nil {
		t.Fatal(err)
	}
	a := &adoptEnv{containerEnv: e, ctr: string(ctr), img: string(img), check: string(ctr)}
	e.guest.reply = func(s string) (string, int) {
		switch {
		case strings.Contains(s, "@@SECTION"):
			return scanOutput(oldImg), 0
		case strings.Contains(s, "@@CONTAINER"):
			return "@@CONTAINER\n" + a.ctr + "\n@@IMAGE\n" + a.img + "\n@@REFID\n" + lrtImg + "\n@@LOGDRIVER\nlocal\n@@COMPOSE\n2.31.0\n@@DIR\nabsent\n", 0
		case strings.Contains(s, "@@CHECK"):
			return "@@CHECK\n" + a.check, 0
		case strings.Contains(s, "rmdir"):
			return "", 0
		case strings.Contains(s, "restored"):
			return "labrat: lrt-host restored\n", 0
		case strings.Contains(s, "labrat: stopping"):
			return "labrat: stopping lrt-host\n", a.swapExit
		case strings.Contains(s, "parked original"):
			return "labrat: removed the parked original\n", 0
		case strings.HasPrefix(s, "docker inspect --type container 'lrt-host'"):
			return a.ctr, 0
		}
		return "", 0
	}
	return a
}

func (a *adoptEnv) preview(t *testing.T) *AdoptPreview {
	t.Helper()
	h, _ := a.st.Host(context.Background(), "qemu/101")
	p, err := a.r.PreviewAdopt(context.Background(), h, lrtID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (a *adoptEnv) run(t *testing.T, hash string) (*store.Job, error) {
	t.Helper()
	ctx := context.Background()
	j, err := a.enqueue(t, KindContainerAdopt, Options{NoSnapshot: true, Adopt: &AdoptPlan{ContainerID: lrtID, ConfigHash: hash}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := a.st.Host(ctx, "qemu/101")
	err = a.r.containerAdopt(ctx, j, h, ParseOptions(j.Options))
	a.finish(t, j, err)
	return j, err
}

func (a *adoptEnv) logs(t *testing.T, id int64) string {
	t.Helper()
	ls, err := a.st.Logs(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.Line + "\n")
	}
	return b.String()
}

func TestAdoptPreview(t *testing.T) {
	a := newAdoptEnv(t)
	p := a.preview(t)
	if !p.OK() || p.Project != "lrt-host" || p.Dir != "/opt/compose/lrt-host" || len(p.Hash) != 16 {
		t.Fatalf("preview %+v", p)
	}
	if strings.Contains(p.Compose, "a$b") || strings.Contains(p.Compose, "a$$b") {
		t.Error("the preview's compose file holds an environment value")
	}
	if len(p.EnvKeys) != 1 || p.EnvKeys[0] != "SECRET" {
		t.Errorf("env keys %v", p.EnvKeys)
	}

	_ = a.st.SetSetting(context.Background(), SettingAdoptDir, "/srv/adopted/")
	if p := a.preview(t); p.Dir != "/srv/adopted/lrt-host" {
		t.Errorf("dir %s with a custom base", p.Dir)
	}
}

func TestAdoptEnqueueGuards(t *testing.T) {
	a := newAdoptEnv(t)
	for _, tc := range []struct {
		name string
		plan *AdoptPlan
		want string
	}{
		{"none", nil, "no container selected"},
		{"no preview", &AdoptPlan{ContainerID: lrtID}, "open the conversion preview"},
		{"compose", &AdoptPlan{ContainerID: webID, ConfigHash: "0123456789abcdef"}, "already managed by compose"},
		{"self", &AdoptPlan{ContainerID: selfID, ConfigHash: "0123456789abcdef"}, "own container"},
	} {
		if _, err := a.enqueue(t, KindContainerAdopt, Options{Adopt: tc.plan}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestAdoptJob(t *testing.T) {
	a := newAdoptEnv(t)
	hash := a.preview(t).Hash
	j, err := a.run(t, hash)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	for _, m := range []string{"@@CHECK", "labrat: stopping", "parked original"} {
		if a.guest.ran(m) != 1 {
			t.Errorf("%q ran %d times", m, a.guest.ran(m))
		}
	}
	if a.guest.ran("restored") != 0 || a.guest.ran("rmdir") != 0 {
		t.Error("a successful conversion rolled back or discarded")
	}
	o := jobOptions(t, a.st, j.ID)
	if o.Adopt == nil || o.Adopt.Restart == "" || o.Adopt.WasRunning || o.Summary() != "lrt-host → compose" {
		t.Errorf("recorded %+v", o.Adopt)
	}
	if l := a.logs(t, j.ID); strings.Contains(l, "a$b") {
		t.Errorf("an environment value reached the job log:\n%s", l)
	}
}

func TestAdoptJobRefusesChangedContainer(t *testing.T) {
	a := newAdoptEnv(t)
	_, err := a.run(t, "0123456789abcdef")
	if err == nil || !strings.Contains(err.Error(), "changed since the preview") {
		t.Fatalf("err = %v", err)
	}
	if a.guest.ran("@@CHECK") != 0 {
		t.Error("wrote files for a changed container")
	}
}

func TestAdoptJobCheckMismatch(t *testing.T) {
	a := newAdoptEnv(t)
	hash := a.preview(t).Hash
	a.check = strings.Replace(a.ctr, "SECRET=a$b", "SECRET=zzzz", 1)
	j, err := a.run(t, hash)
	if err == nil || !strings.Contains(err.Error(), "environment SECRET") || !strings.Contains(err.Error(), "nothing was stopped") {
		t.Fatalf("err = %v", err)
	}
	if a.guest.ran("rmdir") != 1 || a.guest.ran("labrat: stopping") != 0 {
		t.Error("a mismatch must discard the files and stop nothing")
	}
	if l := a.logs(t, j.ID); strings.Contains(l, "a$b") || strings.Contains(l, "zzzz") {
		t.Errorf("an environment value reached the job log:\n%s", l)
	}
}

func TestAdoptJobRollsBack(t *testing.T) {
	a := newAdoptEnv(t)
	hash := a.preview(t).Hash
	a.swapExit = 63
	_, err := a.run(t, hash)
	if err == nil || !strings.Contains(err.Error(), "original was restored") {
		t.Fatalf("err = %v", err)
	}
	if a.guest.ran("restored") != 1 || a.guest.ran("parked original") != 0 {
		t.Error("a failed swap must roll back and keep the original")
	}
}
