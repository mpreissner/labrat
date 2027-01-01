package containers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGroupTags(t *testing.T) {
	tags := []string{"2026.8.5", "2026.8.6", "2026.8.7", "2026.8.8-rc1", "2026.10.0-rc2", "2026.11.0", "2026.11.1",
		"2027.2.0", "2026.11", "latest", "v2026.8.9", "2026.8.9-alpine"}
	for _, tc := range []struct {
		current string
		tags    []string
		want    TagCandidates
	}{
		{"2026.8.5", tags, TagCandidates{Patch: "2026.8.7", Next: "2026.11.1"}},
		// Calendar versions: a new year is the next release line.
		{"2026.11.1", tags, TagCandidates{Next: "2027.2.0"}},
		{"1.27.3", []string{"1.27.4", "1.27.10", "1.28.0", "1.28.2", "1.29.1", "2.0.0", "2.1.0", "1.27.11-alpine"},
			TagCandidates{Patch: "1.27.10", Next: "1.28.2", Major: "2.1.0"}},
		{"1.27.3-alpine", []string{"1.27.4", "1.27.5-alpine", "1.28.0-alpine", "1.27.6-alpine3.20"},
			TagCandidates{Patch: "1.27.5-alpine", Next: "1.28.0-alpine"}},
		{"v1.2.3", []string{"1.2.4", "v1.2.4", "v1.3.0-beta.1"}, TagCandidates{Patch: "v1.2.4"}},
		// Two parts: no next line.
		{"16.4-alpine", []string{"16.6-alpine", "17.2-alpine", "16.6"}, TagCandidates{Patch: "16.6-alpine", Major: "17.2-alpine"}},
		// One part: major only.
		{"16-alpine", []string{"17-alpine", "18-alpine", "16.6-alpine"}, TagCandidates{Major: "18-alpine"}},
		{"latest", tags, TagCandidates{}},
		{"2026.8.8-rc1", tags, TagCandidates{}},
	} {
		if got := GroupTags(tc.current, tc.tags); got != tc.want {
			t.Errorf("GroupTags(%s) = %+v, want %+v", tc.current, got, tc.want)
		}
	}
}

func TestReleaseNotesURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/goauthentik/authentik":          "https://github.com/goauthentik/authentik/releases",
		"https://github.com/goauthentik/authentik.git":      "https://github.com/goauthentik/authentik/releases",
		"https://github.com/docker-library/postgres/tree/x": "https://github.com/docker-library/postgres/releases",
		"https://gitlab.com/a/b":                            "",
		"http://github.com/a/b":                             "",
		"":                                                  "",
	} {
		if got := ReleaseNotesURL(in); got != want {
			t.Errorf("ReleaseNotesURL(%q) = %q, want %q", in, got, want)
		}
	}
}

type memTags struct {
	m  map[string][]string
	at time.Time
}

func (s *memTags) RegistryTags(_ context.Context, key string) ([]string, time.Time, error) {
	if t, ok := s.m[key]; ok {
		return t, s.at, nil
	}
	return nil, time.Time{}, fmt.Errorf("none")
}

func (s *memTags) PutRegistryTags(_ context.Context, key string, tags []string) error {
	s.m[key], s.at = tags, time.Now()
	return nil
}

func TestTagsPagingAndCache(t *testing.T) {
	calls := 0
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = w.Write([]byte(`{"token":"tok"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.Header().Set("Www-Authenticate", `Bearer realm="`+srv.URL+`/token",service="reg"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		calls++
		if r.URL.Query().Get("last") == "" {
			w.Header().Set("Link", `</v2/goauthentik/server/tags/list?n=1000&last=b>; rel="next"`)
			_, _ = w.Write([]byte(`{"tags":["a","b"]}`))
			return
		}
		w.Header().Set("Link", `<https://elsewhere.example/v2/x?last=c>; rel="next"`)
		_, _ = w.Write([]byte(`{"tags":["c"]}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	store := &memTags{m: map[string][]string{}}
	c := NewChecker()
	c.Scheme, c.TagCache = "http", store
	ref := Ref{Registry: host, Repo: "goauthentik/server", Tag: "1"}
	tags, err := c.Tags(context.Background(), ref)
	if err != nil || strings.Join(tags, ",") != "a,b,c" || calls != 2 {
		t.Fatalf("Tags = %v, %v after %d calls; want a,b,c after 2 (the off-host link is not followed)", tags, err, calls)
	}
	if _, err := c.Tags(context.Background(), ref); err != nil || calls != 2 {
		t.Fatalf("second call fetched again (%d calls)", calls)
	}
	// A fresh checker reuses the stored list.
	c2 := NewChecker()
	c2.Scheme, c2.TagCache = "http", store
	if tags, err := c2.Tags(context.Background(), ref); err != nil || len(tags) != 3 || calls != 2 {
		t.Fatalf("stored list not reused: %v %v %d", tags, err, calls)
	}
}

const authentikCompose = `---

services:
  postgresql:
    image: docker.io/library/postgres:16-alpine
    restart: unless-stopped
  server:
    image: ${AUTHENTIK_IMAGE:-ghcr.io/goauthentik/server}:${AUTHENTIK_TAG:-2026.8.5}
    restart: unless-stopped
    command: server
  worker:
    image: ${AUTHENTIK_IMAGE:-ghcr.io/goauthentik/server}:${AUTHENTIK_TAG:-2026.8.5}
    command: worker

volumes:
  database:
    driver: local
`

func TestDetectTagSource(t *testing.T) {
	files := []string{"/opt/a/compose.yml"}
	read := func(compose, env string, envExists bool) map[string]FileContent {
		return map[string]FileContent{
			"/opt/a/compose.yml": {Exists: true, Data: []byte(compose)},
			"/opt/a/.env":        {Exists: envExists, Data: []byte(env)},
		}
	}
	for _, tc := range []struct {
		name, compose, env string
		envExists          bool
		service, current   string
		want               TagSource
		note               string
	}{
		{"default, no .env line", authentikCompose, "PG_PASS=secret\n", true, "server", "2026.8.5",
			TagSource{Kind: SourceDefault, File: "/opt/a/.env", Var: "AUTHENTIK_TAG"}, ""},
		{"default, no .env", authentikCompose, "", false, "worker", "2026.8.5",
			TagSource{Kind: SourceDefault, File: "/opt/a/.env", Var: "AUTHENTIK_TAG"}, ""},
		{"set in .env", authentikCompose, "PG_PASS=secret\nexport  AUTHENTIK_TAG=\"2026.11.1\" # pinned\n", true, "server", "2026.11.1",
			TagSource{Kind: SourceEnv, File: "/opt/a/.env", Var: "AUTHENTIK_TAG", Line: 2, Col: 23}, ""},
		{"set twice", authentikCompose, "AUTHENTIK_TAG=2026.8.5\nAUTHENTIK_TAG=2026.8.5\n", true, "server", "2026.8.5",
			TagSource{}, "more than once"},
		{".env disagrees", authentikCompose, "AUTHENTIK_TAG=2026.8.6\n", true, "server", "2026.8.5", TagSource{}, "but the container runs"},
		{"literal", authentikCompose, "", false, "postgresql", "16-alpine",
			TagSource{Kind: SourceLiteral, File: "/opt/a/compose.yml", Line: 5, Col: 38}, ""},
		{"quoted literal", "services:\n  web:\n    \"image\": \"nginx:1.27.3\" # web\n", "", false, "web", "1.27.3",
			TagSource{Kind: SourceLiteral, File: "/opt/a/compose.yml", Line: 3, Col: 20}, ""},
		{"no default, unset", "services:\n  web:\n    image: nginx:${TAG}\n", "", false, "web", "1.27.3", TagSource{}, "not set"},
		{"computed", "services:\n  web:\n    image: nginx:${MAJ}.${MIN}\n", "", false, "web", "1.27", TagSource{}, "computed"},
		{"no service", authentikCompose, "", false, "redis", "7", TagSource{}, "no image: line"},
		{"digest", "services:\n  web:\n    image: nginx:1.27@sha256:abc\n", "", false, "web", "1.27", TagSource{}, "no tag"},
	} {
		got := DetectTagSource(files, "/opt/a", tc.service, tc.current, read(tc.compose, tc.env, tc.envExists))
		if tc.note != "" {
			if got.Kind != SourceManual || !strings.Contains(got.Note, tc.note) {
				t.Errorf("%s: got %+v, want manual with %q", tc.name, got, tc.note)
			}
			continue
		}
		if got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
	// The last compose file that sets the image wins.
	two := map[string]FileContent{
		"/opt/a/compose.yml":          {Exists: true, Data: []byte(authentikCompose)},
		"/opt/a/compose.override.yml": {Exists: true, Data: []byte("services:\n  server:\n    image: ghcr.io/goauthentik/server:2026.8.5\n")},
	}
	got := DetectTagSource([]string{"/opt/a/compose.yml", "/opt/a/compose.override.yml"}, "/opt/a", "server", "2026.8.5", two)
	if got.Kind != SourceLiteral || got.File != "/opt/a/compose.override.yml" || got.Line != 3 {
		t.Errorf("override: got %+v", got)
	}
}

func TestEditTag(t *testing.T) {
	env := "PG_PASS=secret\r\nexport  AUTHENTIK_TAG=\"2026.11.1\" # pinned\r\n"
	src := TagSource{Kind: SourceEnv, File: "/opt/a/.env", Var: "AUTHENTIK_TAG", Line: 2, Col: 23}
	out, diff, err := EditTag([]byte(env), true, src, "2026.11.1", "2026.11.3")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != strings.Replace(env, "2026.11.1", "2026.11.3", 1) {
		t.Errorf("edit changed more than the tag: %q", out)
	}
	if strings.Contains(diff, "secret") || strings.Contains(diff, "pinned") || !strings.Contains(diff, "+AUTHENTIK_TAG=2026.11.3") {
		t.Errorf("diff = %q", diff)
	}
	if _, _, err := EditTag([]byte(env), true, src, "2026.8.5", "2026.11.3"); err == nil {
		t.Error("edit of a moved token succeeded")
	}
	if _, _, err := EditTag([]byte(env), true, src, "2026.11.1", "x'; rm -rf /"); err == nil {
		t.Error("bad tag accepted")
	}
	out, diff, err = EditTag([]byte("PG_PASS=secret"), true, TagSource{Kind: SourceDefault, File: "/opt/a/.env", Var: "AUTHENTIK_TAG"}, "2026.8.5", "2026.8.7")
	if err != nil || string(out) != "PG_PASS=secret\nAUTHENTIK_TAG=2026.8.7\n" || strings.Contains(diff, "secret") {
		t.Errorf("append: %q %q %v", out, diff, err)
	}
	lit := "services:\n  db:\n    image: postgres:16.4-alpine # keep\n"
	out, _, err = EditTag([]byte(lit), true, TagSource{Kind: SourceLiteral, File: "/c.yml", Line: 3, Col: 20}, "16.4-alpine", "16.6-alpine")
	if err != nil || string(out) != strings.Replace(lit, "16.4", "16.6", 1) {
		t.Errorf("literal: %q %v", out, err)
	}
}

func TestParseFiles(t *testing.T) {
	out := "@@FILE /a/compose.yml\nc2VydmljZXM6\nCg==\n@@END\n@@NOFILE /a/.env\n@@BIG /a/x.yml\n"
	m := ParseFiles(out)
	if string(m["/a/compose.yml"].Data) != "services:\n" || m["/a/.env"].Exists || !m["/a/x.yml"].TooBig {
		t.Fatalf("ParseFiles = %+v", m)
	}
	if Sum(FileContent{}) != "absent" || len(Sum(m["/a/compose.yml"])) != 64 {
		t.Error("Sum")
	}
}

func TestBumpEligibleAndRisk(t *testing.T) {
	cmp := Compose{Project: "a", Service: "server", Dir: "/opt/a", Files: []string{"/opt/a/compose.yml"}}
	cand := TagCandidates{Patch: "2026.8.7", Next: "2026.11.1"}
	src := TagSource{Kind: SourceDefault, File: "/opt/a/.env", Var: "AUTHENTIK_TAG"}
	if e := BumpEligible(ClassOffShelf, cmp, false, false, false, BumpNext, cand, src); !e.OK {
		t.Errorf("next: %+v", e)
	}
	if e := BumpEligible(ClassOffShelf, cmp, false, false, false, BumpPatch, TagCandidates{Next: "x"}, src); e.OK || e.Reason != "no newer patch" {
		t.Errorf("no patch: %+v", e)
	}
	if e := BumpEligible(ClassOffShelf, cmp, false, false, false, BumpPatch, cand, manual(ManualSource)); e.OK || !e.Manual {
		t.Errorf("manual source: %+v", e)
	}
	if e := BumpEligible(ClassCustom, cmp, false, false, false, BumpPatch, cand, src); e.OK {
		t.Errorf("custom: %+v", e)
	}
	r := AssessBump("ghcr.io/goauthentik/server:2026.8.5", nil, BumpNext, "2026.11.1")
	if !r.NoBulk || r.Score != 10+10+40 || !strings.Contains(r.Reasons[0], "2026.8.5 → 2026.11.1") {
		t.Errorf("next risk: %+v", r)
	}
	if r := AssessBump("ghcr.io/goauthentik/server:2026.8.5", nil, BumpPatch, "2026.8.7"); r.NoBulk || r.Score != 40 {
		t.Errorf("patch risk: %+v", r)
	}
	if got, _ := RetagRef("localhost:5000/goauthentik/server:2026.8.5", "2026.8.7"); got != "localhost:5000/goauthentik/server:2026.8.7" {
		t.Errorf("RetagRef = %s", got)
	}
}

// The bump script really runs: with a fake docker it edits only the tag,
// backs the file up, and restores it when compose does not resolve to the
// new reference.
func TestBumpScriptRuns(t *testing.T) {
	if _, err := exec.LookPath("sha256sum"); err != nil {
		t.Skip("sha256sum not installed")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	proj := filepath.Join(dir, "proj")
	for _, d := range []string{bin, proj} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// docker compose config --images prints the tag from .env or the default.
	fake := `#!/bin/sh
log="$(dirname "$0")/calls"; echo "$*" >> "$log"
case "$*" in
  "compose version") exit 0 ;;
  *"config --images"*) t=$(sed -n 's/^AUTHENTIK_TAG=//p' "` + proj + `/.env" 2>/dev/null); [ -n "$RESOLVE" ] && t=$RESOLVE; echo "ghcr.io/goauthentik/server:${t:-2026.8.5}" ;;
  ps*) ;;
esac
exit 0
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	compose := filepath.Join(proj, "compose.yml")
	env := filepath.Join(proj, ".env")
	if err := os.WriteFile(compose, []byte(authentikCompose), 0o644); err != nil {
		t.Fatal(err)
	}
	orig := "PG_PASS=secret\n"
	if err := os.WriteFile(env, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	p := BumpProject{ProjectUpdate: ProjectUpdate{Project: "proj", Dir: proj, Files: []string{compose}, Services: []string{"server", "worker"}},
		OldRef: "ghcr.io/goauthentik/server:2026.8.5", NewRef: "ghcr.io/goauthentik/server:2026.8.7"}
	src := TagSource{Kind: SourceDefault, File: env, Var: "AUTHENTIK_TAG"}
	content, _, err := EditTag([]byte(orig), true, src, "2026.8.5", "2026.8.7")
	if err != nil {
		t.Fatal(err)
	}
	w := BumpWrite{Path: env, Backup: env + ".labrat-7", OldSum: Sum(FileContent{Exists: true, Data: []byte(orig)}), Content: content}
	run := func(script string, extra ...string) (string, int) {
		cmd := exec.Command("/bin/sh", "-s")
		cmd.Stdin = strings.NewReader(script)
		cmd.Env = append(append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH")), extra...)
		out, _ := cmd.CombinedOutput()
		return string(out), cmd.ProcessState.ExitCode()
	}
	pre, err := BumpPreflightScript([]BumpProject{p}, []string{env})
	if err != nil {
		t.Fatal(err)
	}
	if out, code := run(pre); code != 0 {
		t.Fatalf("preflight exit %d: %s", code, out)
	}

	script, err := BumpScript([]BumpProject{p}, []BumpWrite{w})
	if err != nil {
		t.Fatal(err)
	}
	// Compose ignores the edit (say the shell sets the variable): restore.
	if out, code := run(script, "RESOLVE=2026.8.5"); code != 30 {
		t.Fatalf("exit %d, want 30: %s", code, out)
	}
	if b, _ := os.ReadFile(env); string(b) != orig {
		t.Fatalf(".env not restored: %q", b)
	}
	if out, code := run(script); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if b, _ := os.ReadFile(env); string(b) != orig+"AUTHENTIK_TAG=2026.8.7\n" {
		t.Fatalf(".env = %q", b)
	}
	if st, _ := os.Stat(env); st.Mode().Perm() != 0o600 {
		t.Errorf(".env mode changed to %v", st.Mode())
	}
	if b, _ := os.ReadFile(env + ".labrat-7"); string(b) != orig {
		t.Fatalf("backup = %q", b)
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls"))
	if !strings.Contains(string(calls), "pull --ignore-buildable 'server' 'worker'") && !strings.Contains(string(calls), "pull --ignore-buildable server worker") {
		t.Errorf("no pull: %s", calls)
	}
	// Run again: the file changed since it was read.
	if out, code := run(script); code != 31 {
		t.Fatalf("exit %d, want 31: %s", code, out)
	}

	rb, err := BumpRollbackScript([]ProjectUpdate{p.ProjectUpdate}, []BumpRestore{{Path: env, Backup: env + ".labrat-7"}})
	if err != nil {
		t.Fatal(err)
	}
	if out, code := run(rb); code != 0 {
		t.Fatalf("rollback exit %d: %s", code, out)
	}
	if b, _ := os.ReadFile(env); string(b) != orig {
		t.Fatalf("rollback left %q", b)
	}
}
