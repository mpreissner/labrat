package containers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestNormalizeNamespace(t *testing.T) {
	for in, want := range map[string]string{
		"me":                  "docker.io/me",
		" Me/ ":               "docker.io/me",
		"ghcr.io/me/":         "ghcr.io/me",
		"registry.lan:5000/x": "registry.lan:5000/x",
		"localhost/team":      "localhost/team",
		"index.docker.io/me":  "docker.io/me",
		"":                    "",
		"bad name":            "",
		"a@sha256:x":          "",
	} {
		if got := NormalizeNamespace(in); got != want {
			t.Errorf("NormalizeNamespace(%q) = %q, want %q", in, got, want)
		}
	}
	if got := ParseNamespaces("me, ghcr.io/me\n\nregistry.lan:5000/team\r\n"); !reflect.DeepEqual(got,
		[]string{"docker.io/me", "ghcr.io/me", "registry.lan:5000/team"}) {
		t.Errorf("ParseNamespaces: %v", got)
	}
}

func TestClassify(t *testing.T) {
	own := ParseNamespaces("me\nghcr.io/acme")
	cases := []struct {
		name, ref string
		digests   []string
		status    string
		want      string
	}{
		{"hub official", "nginx:1.27", []string{"nginx@sha256:a"}, StatusOutdated, ClassOffShelf},
		{"hub current", "grafana/grafana:11.0.0", []string{"grafana/grafana@sha256:a"}, StatusCurrent, ClassOffShelf},
		{"pinned", "nginx@sha256:abc", []string{"nginx@sha256:abc"}, StatusPinned, ClassPinned},
		{"local build", "myapp:latest", nil, StatusLocal, ClassCustom},
		{"own hub namespace", "me/app:1", []string{"me/app@sha256:a"}, StatusCurrent, ClassCustom},
		{"own ghcr namespace", "ghcr.io/acme/api:2", []string{"ghcr.io/acme/api@sha256:a"}, StatusOutdated, ClassCustom},
		{"namespace prefix only", "ghcr.io/acme-other/api:2", []string{"ghcr.io/acme-other/api@sha256:a"}, StatusCurrent, ClassOffShelf},
		{"renamed", "nginx:1.27", []string{"mirror.lan/nginx@sha256:a"}, StatusUnknown, ClassUnknown},
		{"registry down", "nginx:1.27", []string{"nginx@sha256:a"}, StatusUnknown, ClassUnknown},
		{"bad ref", "", nil, StatusUnknown, ClassUnknown},
	}
	for _, c := range cases {
		got, reason := Classify(c.ref, c.digests, c.status, own)
		if got != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, got, reason, c.want)
		}
		if got != ClassOffShelf && reason == "" {
			t.Errorf("%s: %s needs a reason", c.name, got)
		}
	}
}

func TestRebuildWarnings(t *testing.T) {
	if w := RebuildWarnings(0, "", false); w != nil {
		t.Errorf("none: %v", w)
	}
	w := RebuildWarnings(3, "docker.io/library/alpine:3.20", true)
	if len(w) != 2 || !strings.HasPrefix(w[0], "3 fixable CVEs") || !strings.Contains(w[1], "alpine:3.20 has been updated") {
		t.Errorf("both: %v", w)
	}
	if w := RebuildWarnings(1, "", true); len(w) != 1 || !strings.HasPrefix(w[0], "1 fixable CVE:") {
		t.Errorf("one, no base name: %v", w)
	}
}

func TestFloatingTag(t *testing.T) {
	for tag, want := range map[string]bool{
		"latest": true, "stable": true, "16": true, "16-alpine": true, "v3": true,
		"16.2": false, "1.27.0": false, "3.20.1-alpine": false, "2024.06.01": false,
	} {
		if FloatingTag(tag) != want {
			t.Errorf("FloatingTag(%q) != %v", tag, want)
		}
	}
}

func TestAssessUpdate(t *testing.T) {
	r := AssessUpdate("nginx:1.27.0", nil)
	if r.Score != 10 || r.NoBulk || r.Stateful {
		t.Errorf("pinned version: %+v", r)
	}
	r = AssessUpdate("postgres:16", []string{"privileged"})
	if r.Score != 45 || !r.Stateful || r.NoBulk {
		t.Errorf("postgres:16: %+v", r)
	}
	if !strings.Contains(strings.Join(r.Reasons, "|"), "escape-prone: privileged") {
		t.Errorf("escape reason missing: %v", r.Reasons)
	}
	r = AssessUpdate("postgres:latest", nil)
	if r.Score != 75 || !r.NoBulk {
		t.Errorf("postgres:latest should be excluded from bulk: %+v", r)
	}
	r = AssessUpdate("bitnami/postgresql:latest", nil)
	if !r.Stateful || !r.NoBulk {
		t.Errorf("bitnami/postgresql: %+v", r)
	}
	r = AssessUpdate("traefik:v3", nil)
	if r.Score != 35 || !strings.Contains(strings.Join(r.Reasons, "|"), "other services depend on this") {
		t.Errorf("traefik: %+v", r)
	}
	r = AssessUpdate("ghcr.io/goauthentik/server:2024.6", nil)
	if r.Score != 20 {
		t.Errorf("authentik: %+v", r)
	}
	if r := AssessUpdate("grafana/grafana:11.0.0", nil); r.Stateful || r.Score != 10 {
		t.Errorf("grafana: %+v", r)
	}
}

func TestEligible(t *testing.T) {
	cmp := Compose{Project: "web", Service: "nginx", Dir: "/srv/web", Files: []string{"/srv/web/compose.yml"}}
	ok := func(e Eligibility) bool { return e.OK }
	if e := Eligible(ClassOffShelf, StatusOutdated, cmp, false, false, false, "nginx:1.27"); !ok(e) {
		t.Errorf("eligible: %+v", e)
	}
	for name, e := range map[string]Eligibility{
		"self":     Eligible(ClassOffShelf, StatusOutdated, cmp, false, false, true, "labrat:latest"),
		"custom":   Eligible(ClassCustom, StatusLocal, cmp, false, false, false, "app:1"),
		"pinned":   Eligible(ClassPinned, StatusPinned, cmp, false, false, false, "nginx@sha256:a"),
		"current":  Eligible(ClassOffShelf, StatusCurrent, cmp, false, false, false, "nginx:1.27"),
		"opt out":  Eligible(ClassOffShelf, StatusOutdated, cmp, true, false, false, "nginx:1.27"),
		"excluded": Eligible(ClassOffShelf, StatusOutdated, cmp, false, true, false, "nginx:1.27"),
		"missing":  Eligible(ClassOffShelf, StatusOutdated, Compose{Project: "web", Service: "nginx", Dir: "/srv/web", Files: []string{"/x.yml"}, Missing: true}, false, false, false, "nginx:1.27"),
	} {
		if e.OK || e.Reason == "" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	e := Eligible(ClassOffShelf, StatusOutdated, Compose{}, false, false, false, "nginx:1.27")
	if e.OK || !e.Manual || !strings.Contains(e.Reason, "docker pull nginx:1.27") {
		t.Errorf("docker run container should be manual: %+v", e)
	}
}

func TestIsSelf(t *testing.T) {
	for ref, want := range map[string]bool{"labrat:latest": true, "ghcr.io/me/labrat:1": true, "labrat-db:1": false, "nginx": false} {
		if IsSelf(ref) != want {
			t.Errorf("IsSelf(%q) != %v", ref, want)
		}
	}
}

// shellCheck runs sh -n on a generated script.
func shellCheck(t *testing.T, script string) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "s.sh")
	if err := os.WriteFile(f, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", f).CombinedOutput(); err != nil {
		t.Fatalf("script does not parse: %v\n%s\n%s", err, out, script)
	}
}

func TestUpdateScript(t *testing.T) {
	p := ProjectUpdate{Project: "web", Dir: "/srv/web", Files: []string{"/srv/web/compose.yml", "/srv/web/compose.override.yml"}, Services: []string{"nginx", "app"}}
	s, err := UpdateScript([]ProjectUpdate{p})
	if err != nil {
		t.Fatal(err)
	}
	shellCheck(t, s)
	for _, want := range []string{
		"$dc -p 'web' --project-directory '/srv/web' -f '/srv/web/compose.yml' -f '/srv/web/compose.override.yml' pull --ignore-buildable 'nginx' 'app'",
		"up -d --no-deps 'nginx' 'app'",
		"[ -f '/srv/web/compose.override.yml' ]",
		"label=com.docker.compose.service=app",
		"@@OLD",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	for name, bad := range map[string]ProjectUpdate{
		"project quote":  {Project: "web'; rm -rf /", Dir: "/srv", Files: []string{"/srv/c.yml"}, Services: []string{"a"}},
		"relative dir":   {Project: "web", Dir: "srv", Files: []string{"/srv/c.yml"}, Services: []string{"a"}},
		"dir dotdot":     {Project: "web", Dir: "/srv/../etc", Files: []string{"/srv/c.yml"}, Services: []string{"a"}},
		"file space":     {Project: "web", Dir: "/srv", Files: []string{"/srv/my compose.yml"}, Services: []string{"a"}},
		"file subst":     {Project: "web", Dir: "/srv", Files: []string{"/srv/$(id).yml"}, Services: []string{"a"}},
		"service quote":  {Project: "web", Dir: "/srv", Files: []string{"/srv/c.yml"}, Services: []string{"a'b"}},
		"no services":    {Project: "web", Dir: "/srv", Files: []string{"/srv/c.yml"}},
		"no files":       {Project: "web", Dir: "/srv", Services: []string{"a"}},
		"uppercase name": {Project: "Web", Dir: "/srv", Files: []string{"/srv/c.yml"}, Services: []string{"a"}},
	} {
		if _, err := UpdateScript([]ProjectUpdate{bad}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRollbackScript(t *testing.T) {
	p := ProjectUpdate{Project: "web", Dir: "/srv/web", Files: []string{"/srv/web/compose.yml"}, Services: []string{"nginx"}}
	id := "sha256:" + strings.Repeat("a", 64)
	s, err := RollbackScript([]ProjectUpdate{p}, []Retag{{ImageID: id, Ref: "nginx:1.27"}})
	if err != nil {
		t.Fatal(err)
	}
	shellCheck(t, s)
	if !strings.Contains(s, "docker tag '"+id+"' 'nginx:1.27'") || !strings.Contains(s, "up -d --no-deps 'nginx'") {
		t.Errorf("script:\n%s", s)
	}
	if _, err := RollbackScript([]ProjectUpdate{p}, []Retag{{ImageID: "sha256:zz", Ref: "nginx"}}); err == nil {
		t.Error("bad image ID accepted")
	}
	if _, err := RollbackScript([]ProjectUpdate{p}, []Retag{{ImageID: id, Ref: "nginx;reboot"}}); err == nil {
		t.Error("bad ref accepted")
	}
}

func TestParseOldImages(t *testing.T) {
	id := "sha256:" + strings.Repeat("b", 64)
	got := ParseOldImages("labrat: updating web\n@@OLD /web-nginx-1 " + id + "\n@@OLD /junk notanid\npulling...\n")
	if len(got) != 1 || got["web-nginx-1"] != id {
		t.Errorf("got %v", got)
	}
}

func TestHealth(t *testing.T) {
	s, err := HealthScript([]string{"web-nginx-1", "Db_1"})
	if err != nil {
		t.Fatal(err)
	}
	shellCheck(t, s)
	if _, err := HealthScript([]string{"a'b"}); err == nil {
		t.Error("bad name accepted")
	}
	h := ParseHealth("web-nginx-1\trunning\t\ndb\trunning\tstarting\nold\tmissing\nbad\trunning\tunhealthy\n")
	if !h["web-nginx-1"].Ready() || h["db"].Ready() || h["db"].Settled() {
		t.Errorf("ready/starting: %+v", h)
	}
	if !h["old"].Settled() || h["old"].Ready() || !h["bad"].Settled() || h["bad"].Ready() {
		t.Errorf("missing/unhealthy: %+v", h)
	}
}

func TestOrphanReason(t *testing.T) {
	if OrphanReason("running", false) != "" {
		t.Error("running compose container is not an orphan")
	}
	for _, c := range []struct {
		state   string
		missing bool
		want    string
	}{
		{"exited", true, "stopped, and its compose files are gone"},
		{"running", true, "its compose files are gone"},
		{"exited", false, "stopped"},
		{"created", false, "never started"},
		{"dead", false, "dead"},
	} {
		if got := OrphanReason(c.state, c.missing); !strings.Contains(got, c.want) {
			t.Errorf("%s/%v: %q", c.state, c.missing, got)
		}
	}
}

func TestRemoveScript(t *testing.T) {
	id := strings.Repeat("c", 64)
	img := "sha256:" + strings.Repeat("d", 64)
	s, err := RemoveScript([]RemoveTarget{{ID: id, Name: "old_app-1", ImageID: img}, {ID: strings.Repeat("e", 64), Name: "other", ImageID: img}}, true)
	if err != nil {
		t.Fatal(err)
	}
	shellCheck(t, s)
	if !strings.Contains(s, "docker rm -f '"+id+"'") || strings.Count(s, "docker image rm") != 1 {
		t.Errorf("script:\n%s", s)
	}
	if strings.Contains(s, " -v ") || strings.Contains(s, "volume") {
		t.Errorf("removal must keep volumes:\n%s", s)
	}
	if s, _ := RemoveScript([]RemoveTarget{{ID: id, Name: "a", ImageID: img}}, false); strings.Contains(s, "image rm") {
		t.Errorf("image removed without asking:\n%s", s)
	}
	for name, bad := range map[string]RemoveTarget{
		"short id":  {ID: "abc", Name: "a"},
		"bad name":  {ID: id, Name: "a;reboot"},
		"bad image": {ID: id, Name: "a", ImageID: "sha256:$(id)"},
	} {
		if _, err := RemoveScript([]RemoveTarget{bad}, true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if got := ParseRemoved("@@REMOVED old_app-1\nlabrat: could not remove other\n"); !reflect.DeepEqual(got, []string{"old_app-1"}) {
		t.Errorf("ParseRemoved: %v", got)
	}
}

func TestBaseMoved(t *testing.T) {
	const index = "sha256:index"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/library/alpine/manifests/3.20" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Docker-Content-Digest", index)
		_, _ = w.Write([]byte(`{"manifests":[{"digest":"sha256:amd64"},{"digest":"sha256:arm64"}]}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	c := NewChecker()
	c.Scheme = "http"
	ctx := context.Background()
	base := host + "/library/alpine:3.20"
	for digest, want := range map[string]bool{index: false, "sha256:amd64": false, "sha256:old": true} {
		got, err := c.BaseMoved(ctx, base, digest)
		if err != nil || got != want {
			t.Errorf("%s: moved=%v err=%v, want %v", digest, got, err, want)
		}
	}
	if _, err := c.BaseMoved(ctx, "", "sha256:x"); err == nil {
		t.Error("no labels should be an error")
	}
	if moved, _ := c.BaseMoved(ctx, base+"@sha256:x", "sha256:y"); moved {
		t.Error("base pinned by digest cannot move")
	}
}
