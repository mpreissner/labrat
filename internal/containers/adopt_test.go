package containers

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func loadAdopt(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/adopt/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mutate edits a fixture container's inspect output.
func mutate(t *testing.T, raw []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err != nil {
		t.Fatal(err)
	}
	f(arr[0])
	b, _ := json.Marshal(arr)
	return b
}

func sub(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

func TestMapRunFixtures(t *testing.T) {
	img := loadAdopt(t, "img")
	a, err := MapRun(loadAdopt(t, "net"), img, "local")
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Blockers) != 0 || len(a.Ignored) != 0 {
		t.Fatalf("blockers %v ignored %v", a.Blockers, a.Ignored)
	}
	s := a.Service
	if s.Image != "debian:bookworm-slim" || s.Hostname != "" || s.NetworkMode != "" {
		t.Errorf("basics: %+v", s)
	}
	if n := s.Networks["lrtest-net"]; n == nil || n.IPv4 != "172.29.9.10" || !reflect.DeepEqual(n.Aliases, []string{"lrt-alias"}) {
		t.Errorf("network: %+v", s.Networks)
	}
	if !reflect.DeepEqual(s.ExtraHosts, []string{"h1=10.0.0.1"}) || !reflect.DeepEqual(s.Tmpfs, []string{"/run:size=10m"}) {
		t.Errorf("hosts %v tmpfs %v", s.ExtraHosts, s.Tmpfs)
	}
	if s.Cpus != 1.5 || s.MemLimit != 256<<20 || s.MemSwapLimit != 0 || !s.Init {
		t.Errorf("resources: cpus %v mem %v swap %v init %v", s.Cpus, s.MemLimit, s.MemSwapLimit, s.Init)
	}
	if s.Logging == nil || s.Logging.Options["max-size"] != "10m" {
		t.Errorf("logging: %+v", s.Logging)
	}
	if len(a.Env) != 0 || s.EnvFile != nil {
		t.Errorf("image env should be dropped: %v", a.EnvKeys())
	}

	h, err := MapRun(loadAdopt(t, "host"), img, "local")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Blockers) != 0 {
		t.Fatal(h.Blockers)
	}
	if h.Service.NetworkMode != "host" || h.Service.Hostname != "" || h.Service.Restart != "unless-stopped" || h.Restart != "unless-stopped" {
		t.Errorf("host: %+v", h.Service)
	}
	if h.Env["SECRET"] != "a$b" || len(h.Service.EnvFile) != 1 {
		t.Errorf("env: %v", h.EnvKeys())
	}
	if len(h.Volumes) != 2 || len(h.Ignored) != 1 || !strings.Contains(h.Ignored[0], "anonymous volume") {
		t.Errorf("volumes %v ignored %v", h.Volumes, h.Ignored)
	}
	if h.Hash == a.Hash || !ValidHash(h.Hash) {
		t.Errorf("hash %q", h.Hash)
	}
}

func TestComposeFileKeepsSecretsOut(t *testing.T) {
	h, err := MapRun(loadAdopt(t, "host"), loadAdopt(t, "img"), "local")
	if err != nil {
		t.Fatal(err)
	}
	h.Service.Labels = map[string]string{"price": "$5", "on": "yes", "a b": "c"}
	y := string(ComposeFile("lrt-host", h, time.Unix(0, 0)))
	if strings.Contains(y, "a$b") || strings.Contains(y, "SECRET") {
		t.Errorf("env reached compose.yaml:\n%s", y)
	}
	for _, want := range []string{`price: "$$5"`, `"on": "yes"`, `"a b": "c"`, "format: \"raw\"", "external: true"} {
		if !strings.Contains(y, want) {
			t.Errorf("missing %s in\n%s", want, y)
		}
	}
	if got := string(EnvFileContent(h.Env)); got != "SECRET=a$b\n" {
		t.Errorf("env file %q", got)
	}
}

func TestComposeFileEmptyEntrypoint(t *testing.T) {
	a := &Adoption{Name: "x"}
	ep, cmd := []string{}, []string{"run"}
	a.Service.Image, a.Service.Entrypoint, a.Service.Command = "nginx:1", &ep, &cmd
	y := string(ComposeFile("x", a, time.Unix(0, 0)))
	if !strings.Contains(y, "entrypoint: []") || !strings.Contains(y, "command:\n      - \"run\"") {
		t.Errorf("got\n%s", y)
	}
}

func TestMapRunBlockers(t *testing.T) {
	img := loadAdopt(t, "img")
	cases := map[string]struct {
		f    func(m map[string]any)
		want string
	}{
		"links":      {func(m map[string]any) { sub(m, "HostConfig")["Links"] = []string{"/db:/x/db"} }, "legacy --link"},
		"autoremove": {func(m map[string]any) { sub(m, "HostConfig")["AutoRemove"] = true }, "--rm"},
		"runtime":    {func(m map[string]any) { sub(m, "HostConfig")["Runtime"] = "nvidia" }, "nvidia runtime"},
		"image id":   {func(m map[string]any) { sub(m, "Config")["Image"] = "8fc23199a669" }, "image ID"},
		"unknown":    {func(m map[string]any) { sub(m, "HostConfig")["Frobnicate"] = 3 }, "HostConfig.Frobnicate"},
		"owner":      {func(m map[string]any) { sub(m, "Config")["Labels"] = map[string]string{"io.hass.type": "addon"} }, "home-assistant"},
		"compose": {func(m map[string]any) {
			sub(m, "Config")["Labels"] = map[string]string{"com.docker.compose.project": "p"}
		}, "already managed"},
		"env newline": {func(m map[string]any) {
			sub(m, "Config")["Env"] = []string{"K=a\nb"}
		}, "line break"},
		"mount option": {func(m map[string]any) {
			sub(m, "HostConfig")["Mounts"] = []map[string]any{{"Type": "bind", "Target": "/x", "BindOptions": map[string]any{"NonRecursive": true}}}
		}, "NonRecursive"},
		"apparmor": {func(m map[string]any) { m["AppArmorProfile"] = "custom" }, "AppArmor"},
	}
	for name, c := range cases {
		a, err := MapRun(mutate(t, loadAdopt(t, "net"), c.f), img, "local")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(strings.Join(a.Blockers, "|"), c.want) {
			t.Errorf("%s: blockers %v, want %q", name, a.Blockers, c.want)
		}
	}
}

func TestDiff(t *testing.T) {
	img := loadAdopt(t, "img")
	a, _ := MapRun(loadAdopt(t, "net"), img, "local")
	b, _ := MapRun(mutate(t, loadAdopt(t, "net"), func(m map[string]any) {
		m["Name"] = "/other"
		sub(m, "HostConfig")["Memory"] = 1 << 30
		sub(m, "HostConfig")["MemorySwap"] = 2 << 30
	}), img, "local")
	if d := Diff(&a.Service, &b.Service); !reflect.DeepEqual(d, []string{"mem_limit"}) {
		t.Errorf("diff %v", d)
	}
	if d := DiffEnv(map[string]string{"A": "1", "B": "2"}, map[string]string{"A": "1", "B": "3", "C": ""}); !reflect.DeepEqual(d, []string{"B", "C"}) {
		t.Errorf("env diff %v", d)
	}
}

func TestAdoptHelpers(t *testing.T) {
	for v, ok := range map[string]bool{"2.29.7": false, "2.30.0": true, "v2.40.3": true, "5.8.1": true, "1.29.2": false, "missing": false} {
		if AdoptComposeOK(v) != ok {
			t.Errorf("compose %s: want %v", v, ok)
		}
	}
	for in, want := range map[string]string{"Open-WebUI": "open-webui", "my.app_1": "myapp_1", "--x": "x", "...": "container"} {
		if got := ProjectName(in); got != want {
			t.Errorf("ProjectName(%q) = %q, want %q", in, got, want)
		}
	}
	if got := OwnerFromLabels([]string{"foo", "com.docker.swarm.service.id"}); got != OwnerSwarm {
		t.Errorf("owner %q", got)
	}
	if e := AdoptEligible("docker", "", "", false, false, false); !e.OK {
		t.Error("plain docker container should be eligible")
	}
	if e := AdoptEligible("podman", "", "", false, false, false); e.OK {
		t.Error("podman should not be eligible")
	}
	if e := AdoptEligible("docker", "proj", "", false, false, false); e.OK || !strings.Contains(e.Reason, "compose") {
		t.Errorf("compose container: %+v", e)
	}
	if d, err := AdoptDir("", "web"); err != nil || d != "/opt/compose/web" {
		t.Errorf("AdoptDir default: %q %v", d, err)
	}
	if _, err := AdoptDir("/opt/../etc", "web"); err == nil {
		t.Error("AdoptDir accepted a non-clean path")
	}
	if _, err := AdoptDir("relative", "web"); err == nil {
		t.Error("AdoptDir accepted a relative path")
	}
}

func TestAdoptScriptsValidate(t *testing.T) {
	good := AdoptTarget{ID: strings.Repeat("a", 64), Name: "web", Project: "web", Dir: "/opt/compose/web", JobID: 7, Restart: "always", Running: true}
	for _, f := range []func(AdoptTarget) (string, error){AdoptSwapScript, AdoptRollbackScript, AdoptFinishScript, AdoptDiscardScript} {
		if _, err := f(good); err != nil {
			t.Fatal(err)
		}
	}
	bad := []AdoptTarget{good, good, good, good, good}
	bad[0].Name = "web'; rm -rf /"
	bad[1].Dir = "/opt/compose/other"
	bad[2].Restart = "always'"
	bad[3].ID = "abc"
	bad[4].Dir = "/web"
	for i, b := range bad {
		if _, err := AdoptSwapScript(b); err == nil {
			t.Errorf("bad target %d accepted", i)
		}
	}
	s, _ := AdoptSwapScript(good)
	if !strings.Contains(s, "web-labrat-7") || !strings.Contains(s, "up -d --pull never") {
		t.Errorf("swap script:\n%s", s)
	}
	good.Running = false
	s, _ = AdoptSwapScript(good)
	if strings.Contains(s, "up -d") || !strings.Contains(s, "create --pull never") {
		t.Errorf("swap of a stopped container should only create:\n%s", s)
	}
	r, _ := AdoptRollbackScript(good)
	if !strings.Contains(r, "--restart='always'") || strings.Contains(r, "docker start") || !strings.Contains(r, "web.failed-7") {
		t.Errorf("rollback script:\n%s", r)
	}
	if f, _ := AdoptFinishScript(good); strings.Contains(f, " -v") {
		t.Error("finish must keep volumes")
	}
}

func TestParseAdoptFacts(t *testing.T) {
	out := "@@CONTAINER\n[{\"Id\":\"x\"}]\n@@IMAGE\n[{\"Id\":\"sha256:1\"}]\n@@REFID\nsha256:1\n@@LOGDRIVER\njson-file\n@@COMPOSE\n2.31.0\n@@DIR\nabsent\n"
	f, err := ParseAdoptFacts(out)
	if err != nil {
		t.Fatal(err)
	}
	if f.LogDriver != "json-file" || f.Compose != "2.31.0" || f.Dir != "absent" {
		t.Errorf("%+v", f)
	}
	if err := f.Check("sha256:1"); err != nil {
		t.Error(err)
	}
	if err := f.Check("sha256:2"); err == nil || !strings.Contains(err.Error(), "different image") {
		t.Errorf("moved tag: %v", err)
	}
	f.Dir = "taken"
	if f.Check("sha256:1") == nil {
		t.Error("taken dir accepted")
	}
	f.Dir, f.Compose = "empty", "2.20.0"
	if f.Check("sha256:1") == nil {
		t.Error("old compose accepted")
	}
}
