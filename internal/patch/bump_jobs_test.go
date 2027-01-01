package patch

import (
	"context"
	"encoding/base64"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/store"
)

var (
	bWebID  = strings.Repeat("5", 64)
	bDBID   = strings.Repeat("6", 64)
	bApp1ID = strings.Repeat("7", 64)
	bApp2ID = strings.Repeat("8", 64)
	bManID  = strings.Repeat("9", 64)
)

const (
	bumpCompose = "services:\n  web:\n    image: nginx:1.27.1\n  db:\n    image: postgres:16.4\n" +
		"  app1:\n    image: redis:${REDIS_TAG}\n  app2:\n    image: redis:${REDIS_TAG}\n  man:\n    image: caddy:${CADDY_TAG:?set it}\n"
	bumpEnv = "SECRET=hunter2\nREDIS_TAG=7.2.4\n"
	// CADDY_TAG is not set in .env and has no default: only a person can
	// say where it comes from.
)

var bumpFiles = map[string]string{"/srv/site/compose.yml": bumpCompose, "/srv/site/.env": bumpEnv}

func bumpContents() map[string]containers.FileContent {
	m := map[string]containers.FileContent{}
	for p, d := range bumpFiles {
		m[p] = containers.FileContent{Exists: true, Data: []byte(d)}
	}
	return m
}

// filesReply answers ReadFilesScript with bumpFiles.
func filesReply() string {
	var b strings.Builder
	for _, p := range []string{"/srv/site/compose.yml", "/srv/site/.env"} {
		b.WriteString("@@FILE " + p + "\n" + base64.StdEncoding.EncodeToString([]byte(bumpFiles[p])) + "\n@@END\n")
	}
	return b.String()
}

// addBumpContainers puts containers with version tags in the env's scan,
// their tag sources found the way a scan finds them.
func addBumpContainers(t *testing.T, e *containerEnv) {
	t.Helper()
	files := []string{"/srv/site/compose.yml"}
	mk := func(id, name, ref, img, patch, next string) store.Container {
		r, err := containers.ParseRef(ref)
		if err != nil {
			t.Fatal(err)
		}
		src := containers.DetectTagSource(files, "/srv/site", name, r.Tag, bumpContents())
		return store.Container{ID: id, Name: name, ImageRef: ref, ImageID: img, State: "running", Project: "site", Service: name,
			ComposeDir: "/srv/site", ComposeFiles: files, UpdateStatus: containers.StatusCurrent, UpdateClass: containers.ClassOffShelf,
			TagPatch: patch, TagNext: next, TagSource: src.Kind, TagFile: src.File, TagVar: src.Var, TagKey: src.Key(), TagNote: src.Note}
	}
	cs := []store.Container{
		mk(bWebID, "web", "nginx:1.27.1", oldImg, "1.27.3", "1.28.0"),
		mk(bDBID, "db", "postgres:16.4", dbImg, "16.6", "17.2"),
		mk(bApp1ID, "app1", "redis:7.2.4", dbImg, "7.2.5", ""),
		mk(bApp2ID, "app2", "redis:7.2.4", dbImg, "7.2.5", ""),
		mk(bManID, "man", "caddy:2.8.1", dbImg, "2.8.4", ""),
	}
	for _, c := range cs[:4] {
		if c.TagKey == "" {
			t.Fatalf("%s: no tag source found: %+v", c.Name, c)
		}
	}
	if cs[4].TagSource != containers.SourceManual {
		t.Fatalf("man: source %q, want manual", cs[4].TagSource)
	}
	if err := e.st.PutContainers(context.Background(), e.scan, cs); err != nil {
		t.Fatal(err)
	}
}

func TestContainerBumpGuards(t *testing.T) {
	e := newContainerEnv(t)
	addBumpContainers(t, e)
	one := func(id string) []ContainerChange { return []ContainerChange{{ID: id}} }
	for _, tc := range []struct {
		name string
		opts Options
		want string
	}{
		{"bad group", Options{Bump: "minor", Containers: one(bWebID)}, "choose patch or next"},
		{"next in bulk", Options{Bump: containers.BumpNext, AllEligible: true, ReadNotes: true}, "never bumped in bulk"},
		{"next two", Options{Bump: containers.BumpNext, ReadNotes: true, Containers: []ContainerChange{{ID: bWebID}, {ID: bDBID}}}, "one container at a time"},
		{"next unread", Options{Bump: containers.BumpNext, Containers: one(bWebID)}, "release notes"},
		{"next no snapshot", Options{Bump: containers.BumpNext, ReadNotes: true, NoSnapshot: true, Containers: one(bWebID)}, "always takes a snapshot"},
		{"no next", Options{Bump: containers.BumpNext, ReadNotes: true, Containers: one(bApp1ID)}, "no next release"},
		{"manual source", Options{Bump: containers.BumpPatch, Containers: one(bManID)}, "CADDY_TAG"},
		{"custom", Options{Bump: containers.BumpPatch, Containers: one(selfID)}, "own container"},
		{"nothing", Options{Bump: containers.BumpPatch}, "no containers selected"},
	} {
		if _, err := e.enqueue(t, KindContainerBump, tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}

	// Selecting one service that shares a .env variable moves both.
	j, err := e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpPatch, Containers: one(bApp1ID)})
	if err != nil {
		t.Fatal(err)
	}
	o := ParseOptions(j.Options)
	if len(o.BumpPlans) != 1 || len(o.Containers) != 2 {
		t.Fatalf("shared variable froze %+v", o)
	}
	if p := o.BumpPlans[0]; p.Source != containers.SourceEnv || p.Var != "REDIS_TAG" || p.OldTag != "7.2.4" || p.NewTag != "7.2.5" ||
		strings.Join(p.Containers, ",") != "app1,app2" {
		t.Fatalf("plan %+v", p)
	}
	e.finish(t, j, nil)

	// A bulk patch bump takes every eligible token, and skips the manual one.
	j, err = e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpPatch, AllEligible: true})
	if err != nil {
		t.Fatal(err)
	}
	o = ParseOptions(j.Options)
	var got []string
	for _, p := range o.BumpPlans {
		got = append(got, strings.Join(p.Containers, "+"))
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "app1+app2,db,web" || o.AllEligible {
		t.Fatalf("bulk plans %v (all eligible %v), want app1+app2, db and web", got, o.AllEligible)
	}
	e.finish(t, j, nil)

	// The next release of one container, read and snapshotted.
	j, err = e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpNext, ReadNotes: true, Containers: one(bWebID)})
	if err != nil {
		t.Fatal(err)
	}
	if o := ParseOptions(j.Options); len(o.BumpPlans) != 1 || o.BumpPlans[0].NewTag != "1.28.0" {
		t.Fatalf("next froze %+v", o.BumpPlans)
	}
}

// bumpGuest answers a bump's scripts; bumpExit is the bump script's exit.
type bumpGuest struct {
	bumpExit int
	script   string // the last bump script
}

func (b *bumpGuest) reply(s string) (string, int) {
	switch {
	case strings.Contains(s, "@@SECTION"):
		return scanOutput(newImg), 0
	case strings.Contains(s, "@@FILE"):
		return filesReply(), 0
	case strings.Contains(s, "@@OLD"):
		b.script = s
		if b.bumpExit != 0 {
			return "", b.bumpExit
		}
		return "@@OLD /web " + oldImg + "\n@@OLD /db " + dbImg + "\n@@OLD /app1 " + dbImg + "\n@@OLD /app2 " + dbImg + "\n", 0
	case strings.Contains(s, "labrat: restored"):
		b.script = s
		return "labrat: restored\n", 0
	case strings.Contains(s, "labrat: compose is"):
		return "labrat: compose is docker compose\n", 0
	case strings.Contains(s, "{{.State.Status}}"):
		return "web\trunning\thealthy\ndb\trunning\thealthy\napp1\trunning\thealthy\napp2\trunning\thealthy\n", 0
	}
	return "", 0
}

// decodedWrite returns the content a bump script writes.
func decodedWrite(t *testing.T, script string) string {
	t.Helper()
	i := strings.Index(script, "printf '%s' '")
	if i < 0 {
		t.Fatal("bump script writes nothing")
	}
	rest := script[i+len("printf '%s' '"):]
	b, err := base64.StdEncoding.DecodeString(rest[:strings.Index(rest, "'")])
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestContainerBumpEnvKeepsSecretsOutOfTheLog(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)
	addBumpContainers(t, e)
	g := &bumpGuest{}
	e.guest.reply = g.reply

	j, err := e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpPatch, NoSnapshot: true, Containers: []ContainerChange{{ID: bApp1ID}}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := e.st.Host(ctx, "qemu/101")
	if err := e.r.containerBump(ctx, j, h, ParseOptions(j.Options)); err != nil {
		t.Fatalf("bump: %v", err)
	}
	if got := decodedWrite(t, g.script); got != "SECRET=hunter2\nREDIS_TAG=7.2.5\n" {
		t.Fatalf("wrote .env %q", got)
	}
	o := jobOptions(t, e.st, j.ID)
	if p := o.BumpPlans[0]; p.Backup != "/srv/site/.env.labrat-"+itoa(j.ID) || p.Created {
		t.Fatalf("plan after the run %+v", p)
	}
	for _, c := range o.Containers {
		if c.OldImage != dbImg {
			t.Errorf("%s: old image %q", c.Name, c.OldImage)
		}
	}
	logs, _ := e.st.Logs(ctx, j.ID)
	var all strings.Builder
	for _, l := range logs {
		all.WriteString(l.Line + "\n")
	}
	if strings.Contains(all.String(), "hunter2") {
		t.Fatalf("the job log holds a .env secret:\n%s", all.String())
	}
	if !strings.Contains(all.String(), "REDIS_TAG=7.2.5") {
		t.Errorf("the job log does not show the edit:\n%s", all.String())
	}
}

func TestContainerBumpFailureLeavesFiles(t *testing.T) {
	ctx := context.Background()
	for _, exit := range []int{30, 31, 35} {
		e := newContainerEnv(t)
		addBumpContainers(t, e)
		g := &bumpGuest{bumpExit: exit}
		e.guest.reply = g.reply
		j, err := e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpPatch, NoSnapshot: true, Containers: []ContainerChange{{ID: bWebID}}})
		if err != nil {
			t.Fatal(err)
		}
		h, _ := e.st.Host(ctx, "qemu/101")
		err = e.r.containerBump(ctx, j, h, ParseOptions(j.Options))
		if err == nil || !strings.Contains(err.Error(), "left as they were") {
			t.Fatalf("exit %d: err = %v", exit, err)
		}
		if got := decodedWrite(t, g.script); !strings.Contains(got, "image: nginx:1.27.3\n") || strings.Contains(got, "1.27.1") {
			t.Fatalf("exit %d: would have written %q", exit, got)
		}
		if p := jobOptions(t, e.st, j.ID).BumpPlans[0]; p.Backup != "" {
			t.Fatalf("exit %d: backup recorded %+v", exit, p)
		}
		e.finish(t, j, err)
		if _, err := e.enqueue(t, KindContainerRollback, Options{FromJob: j.ID}); err == nil {
			t.Fatalf("exit %d: a bump that changed nothing can be rolled back", exit)
		}
	}
}

// A file moved since the scan stops the bump before anything runs.
func TestContainerBumpTokenMoved(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)
	addBumpContainers(t, e)
	g := &bumpGuest{}
	e.guest.reply = func(s string) (string, int) {
		if strings.Contains(s, "@@FILE") {
			moved := "services:\n  web:\n    image: nginx:${NGINX_TAG}\n"
			return "@@FILE /srv/site/compose.yml\n" + base64.StdEncoding.EncodeToString([]byte(moved)) + "\n@@END\n", 0
		}
		return g.reply(s)
	}
	j, err := e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpPatch, NoSnapshot: true, Containers: []ContainerChange{{ID: bWebID}}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := e.st.Host(ctx, "qemu/101")
	if err := e.r.containerBump(ctx, j, h, ParseOptions(j.Options)); err == nil || !strings.Contains(err.Error(), "rescan first") {
		t.Fatalf("err = %v, want rescan first", err)
	}
	if e.guest.ran("labrat: compose is") != 0 || e.guest.ran("@@OLD") != 0 {
		t.Fatal("scripts ran after the token moved")
	}
}

// Rolling back a stateful image's bump needs a second confirmation, then
// restores the file from its backup.
func TestContainerBumpRollback(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)
	addBumpContainers(t, e)
	g := &bumpGuest{}
	e.guest.reply = g.reply
	j, err := e.enqueue(t, KindContainerBump, Options{Bump: containers.BumpPatch, NoSnapshot: true, Containers: []ContainerChange{{ID: bDBID}}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := e.st.Host(ctx, "qemu/101")
	if err := e.r.containerBump(ctx, j, h, ParseOptions(j.Options)); err != nil {
		t.Fatalf("bump: %v", err)
	}
	e.finish(t, j, nil)
	done, _ := e.st.Job(ctx, j.ID)
	if who := BumpRestoreNeedsConfirm(done); strings.Join(who, ",") != "db" {
		t.Fatalf("needs confirm %v, want db", who)
	}
	if !CanRollBackContainers(done) {
		t.Fatal("a finished bump cannot be rolled back")
	}

	if _, err := e.enqueue(t, KindContainerRollback, Options{FromJob: j.ID}); err == nil || !strings.Contains(err.Error(), "snapshot is the safe rollback") {
		t.Fatalf("unconfirmed rollback err = %v", err)
	}
	rb, err := e.enqueue(t, KindContainerRollback, Options{FromJob: j.ID, ConfirmRestore: true})
	if err != nil {
		t.Fatal(err)
	}
	h, _ = e.st.Host(ctx, "qemu/101")
	if err := e.r.containerRollback(ctx, rb, h, ParseOptions(rb.Options)); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	backup := "/srv/site/compose.yml.labrat-" + itoa(j.ID)
	if !strings.Contains(g.script, "cat '"+backup+"' > '/srv/site/compose.yml'") || !strings.Contains(g.script, "up -d --no-deps") {
		t.Fatalf("rollback script:\n%s", g.script)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
