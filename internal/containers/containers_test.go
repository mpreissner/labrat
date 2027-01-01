package containers

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		in   string
		want Ref
	}{
		{"nginx", Ref{"docker.io", "library/nginx", "latest", ""}},
		{"nginx:1.27", Ref{"docker.io", "library/nginx", "1.27", ""}},
		{"grafana/grafana:11.0.0", Ref{"docker.io", "grafana/grafana", "11.0.0", ""}},
		{"docker.io/library/redis:7", Ref{"docker.io", "library/redis", "7", ""}},
		{"index.docker.io/redis", Ref{"docker.io", "library/redis", "latest", ""}},
		{"ghcr.io/home-assistant/home-assistant:stable", Ref{"ghcr.io", "home-assistant/home-assistant", "stable", ""}},
		{"localhost:5000/app", Ref{"localhost:5000", "app", "latest", ""}},
		{"localhost/app:dev", Ref{"localhost", "app", "dev", ""}},
		{"lscr.io/linuxserver/Plex", Ref{"lscr.io", "linuxserver/plex", "latest", ""}},
		{"nginx@sha256:abc", Ref{"docker.io", "library/nginx", "", "sha256:abc"}},
		{"nginx:1.27@sha256:abc", Ref{"docker.io", "library/nginx", "1.27", "sha256:abc"}},
	}
	for _, c := range cases {
		got, err := ParseRef(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: got %+v want %+v", c.in, got, c.want)
		}
	}
	for _, bad := range []string{"", "nginx@abc", ":tag"} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestSameRepo(t *testing.T) {
	r, _ := ParseRef("nginx:1.27")
	if d, ok := r.SameRepo("nginx@sha256:aa"); !ok || d != "sha256:aa" {
		t.Errorf("short name: %v %v", d, ok)
	}
	if _, ok := r.SameRepo("docker.io/library/nginx@sha256:aa"); !ok {
		t.Error("qualified name should match")
	}
	if _, ok := r.SameRepo("ghcr.io/x/nginx@sha256:aa"); ok {
		t.Error("other registry should not match")
	}
}

func TestParseChallenge(t *testing.T) {
	p := parseChallenge(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull"`)
	if p["realm"] != "https://auth.docker.io/token" || p["service"] != "registry.docker.io" || p["scope"] != "repository:library/nginx:pull" {
		t.Errorf("got %v", p)
	}
	p = parseChallenge(`bearer realm=https://x/token, service=x`)
	if p["realm"] != "https://x/token" || p["service"] != "x" {
		t.Errorf("unquoted: %v", p)
	}
	if len(parseChallenge(`Basic realm="x"`)) != 0 {
		t.Error("basic should be ignored")
	}
}

// fakeRegistry serves one repo that needs an anonymous token.
func fakeRegistry(t *testing.T, digest string, headDigest bool) (*httptest.Server, *int32) {
	var calls int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		switch {
		case r.URL.Path == "/token":
			if r.URL.Query().Get("scope") != "repository:team/app:pull" {
				http.Error(w, "bad scope", 400)
				return
			}
			_, _ = w.Write([]byte(`{"token":"tok"}`))
		case strings.HasPrefix(r.URL.Path, "/v2/team/app/manifests/"):
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="fake"`)
				w.WriteHeader(401)
				return
			}
			if !strings.HasSuffix(r.URL.Path, "/1.0") {
				w.WriteHeader(404)
				return
			}
			if headDigest || r.Method == http.MethodGet {
				w.Header().Set("Docker-Content-Digest", digest)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestCheckerStatus(t *testing.T) {
	srv, calls := fakeRegistry(t, "sha256:new", true)
	host := strings.TrimPrefix(srv.URL, "http://")
	c := NewChecker()
	c.Scheme = "http"
	ctx := context.Background()
	ref := host + "/team/app:1.0"

	if s, remote, _ := c.Status(ctx, ref, []string{host + "/team/app@sha256:new"}); s != StatusCurrent || remote != "sha256:new" {
		t.Errorf("current: %s %s", s, remote)
	}
	if s, _, _ := c.Status(ctx, ref, []string{host + "/team/app@sha256:old"}); s != StatusOutdated {
		t.Errorf("outdated: %s", s)
	}
	if n := atomic.LoadInt32(calls); n != 3 {
		t.Errorf("second lookup should be cached; %d calls", n)
	}
	if s, _, _ := c.Status(ctx, ref, nil); s != StatusLocal {
		t.Errorf("local: %s", s)
	}
	if s, _, _ := c.Status(ctx, ref+"@sha256:x", nil); s != StatusPinned {
		t.Errorf("pinned: %s", s)
	}
	if s, _, _ := c.Status(ctx, ref, []string{"other/app@sha256:x"}); s != StatusUnknown {
		t.Errorf("renamed: %s", s)
	}
	if s, _, d := c.Status(ctx, host+"/team/app:2.0", []string{host + "/team/app@sha256:x"}); s != StatusUnknown || d != "tag no longer published" {
		t.Errorf("missing tag: %s %q", s, d)
	}
}

func TestCheckerGetFallback(t *testing.T) {
	srv, _ := fakeRegistry(t, "sha256:new", false)
	host := strings.TrimPrefix(srv.URL, "http://")
	c := NewChecker()
	c.Scheme = "http"
	if s, _, d := c.Status(context.Background(), host+"/team/app:1.0", []string{host + "/team/app@sha256:new"}); s != StatusCurrent {
		t.Errorf("got %s %q", s, d)
	}
}

func TestParseReport(t *testing.T) {
	js := `{"Metadata":{"OS":{"Family":"debian","Name":"12.8"}},"Results":[
	 {"Target":"x (debian 12.8)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2024-1","PkgName":"openssl","InstalledVersion":"3.0.1","FixedVersion":"3.0.2","Status":"fixed","Severity":"HIGH","Title":"bad","PrimaryURL":"https://x",
	   "CVSS":{"redhat":{"V3Vector":"R","V3Score":7.0},"nvd":{"V3Vector":"N","V3Score":7.5}}},
	  {"VulnerabilityID":"CVE-2024-2","PkgName":"zlib","InstalledVersion":"1","Status":"affected","Severity":"","Description":"line one\nline two",
	   "CVSS":{"ghsa":{"V3Vector":"G","V3Score":5.0}}}]},
	 {"Target":"app","Class":"lang-pkgs","Type":"gobinary"}]}`
	r, err := ParseReport([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	if r.OS != "debian 12.8" || len(r.Findings) != 2 {
		t.Fatalf("got %+v", r)
	}
	a, b := r.Findings[0], r.Findings[1]
	if a.Severity != "high" || a.CVSSScore != 7.5 || a.CVSSVector != "N" || !a.Fixable() || a.PkgType != "debian" {
		t.Errorf("a: %+v", a)
	}
	if b.Severity != "unknown" || b.CVSSScore != 5.0 || b.Title != "line one" || b.Fixable() {
		t.Errorf("b: %+v", b)
	}
	if _, err := ParseReport([]byte("nope")); err == nil {
		t.Error("expected error")
	}
}

func TestSBOMScript(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	for _, rt := range []string{"", "docker", "podman"} {
		s, err := SBOMScript(rt, DefaultTrivyImage, id)
		if err != nil {
			t.Fatal(rt, err)
		}
		if !strings.Contains(s, "IMG='"+id+"'") || !strings.Contains(s, "TRIVY='"+DefaultTrivyImage+"'") {
			t.Error(rt, "script missing image or trivy")
		}
		if err := exec.Command("sh", "-n", "-c", s).Run(); err != nil {
			t.Errorf("%s: sh -n: %v", rt, err)
		}
	}
	d, _ := SBOMScript("docker", DefaultTrivyImage, id)
	if strings.Contains(d, "podman") || !strings.Contains(d, "docker run --rm -v /var/run/docker.sock") {
		t.Error("docker script changed")
	}
	p, _ := SBOMScript("podman", DefaultTrivyImage, id)
	for _, want := range []string{
		"systemctl enable --now podman.socket",
		"@@SECTION host_change",
		HostChangePodmanSocket,
		`-v "$SOCK":/var/run/docker.sock:ro`,
		"podman image save --format docker-archive",
		"--network none",
		"--input /in/img.tar",
		`[ "$need" -gt "${free:-0}" ]`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("podman script lacks %q", want)
		}
	}
	if _, err := SBOMScript("lxc", DefaultTrivyImage, id); err == nil {
		t.Error("unknown runtime accepted")
	}
	if _, err := SBOMScript("docker", DefaultTrivyImage, "sha256:x';rm -rf /'"); err == nil {
		t.Error("bad id accepted")
	}
	if _, err := SBOMScript("docker", "trivy'; reboot", id); err == nil {
		t.Error("bad trivy image accepted")
	}
}

func TestSBOMHostChange(t *testing.T) {
	out := "@@SECTION host_change\n" + HostChangePodmanSocket + "\n@@SECTION note\n@@SECTION end\n"
	if got := SBOMHostChange(out); got != HostChangePodmanSocket {
		t.Errorf("got %q", got)
	}
	if got := SBOMHostChange("@@SECTION note\n@@SECTION end\n"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestParseSBOMOutput(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX"}`
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(doc))
	_ = zw.Close()
	b64 := base64.StdEncoding.EncodeToString(buf.Bytes())
	wrapped := b64[:10] + "\n" + b64[10:]

	out := "@@SECTION note\n" + NoteJavaSkipped + "\n@@SECTION encoding\ngzip-base64\n@@SECTION sbom\n" + wrapped + "\n@@SECTION end\n"
	gz, note, err := ParseSBOMOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	if note != NoteJavaSkipped {
		t.Errorf("note %q", note)
	}
	if raw, _ := Gunzip(gz); string(raw) != doc {
		t.Errorf("round trip: %q", raw)
	}

	gz, note, err = ParseSBOMOutput("@@SECTION note\n@@SECTION encoding\nplain\n@@SECTION sbom\n" + doc + "\n@@SECTION end\n")
	if err != nil || note != "" {
		t.Fatal(err, note)
	}
	if raw, _ := Gunzip(gz); string(raw) != doc {
		t.Errorf("plain: %q", raw)
	}

	if _, _, err := ParseSBOMOutput("@@SECTION note\n@@SECTION encoding\ngzip-base64\n@@SECTION sbom\nabc"); err == nil {
		t.Error("truncated output accepted")
	}
}
