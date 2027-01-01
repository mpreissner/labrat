package patch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

var (
	oldImg = "sha256:" + strings.Repeat("a", 64)
	newImg = "sha256:" + strings.Repeat("b", 64)
	dbImg  = "sha256:" + strings.Repeat("d", 64)
	webID  = strings.Repeat("1", 64)
	dbID   = strings.Repeat("2", 64)
	oldID  = strings.Repeat("3", 64)
	selfID = strings.Repeat("4", 64)
)

// fakeGuest answers guest agent calls for one qemu guest. Each script is
// answered by reply, keyed on what the script does.
type fakeGuest struct {
	mu      sync.Mutex
	scripts []string
	reply   func(script string) (out string, exit int)
}

func (g *fakeGuest) handler() http.Handler {
	outs := map[int]string{}
	exits := map[int]int{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/status/current"):
			_, _ = w.Write([]byte(`{"data":{"status":"running"}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/get-osinfo"):
			_, _ = w.Write([]byte(`{"data":{"result":{"id":"debian","name":"Debian"}}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/exec"):
			var body struct {
				Input string `json:"input-data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			g.scripts = append(g.scripts, body.Input)
			pid := len(g.scripts)
			outs[pid], exits[pid] = g.reply(body.Input)
			_, _ = fmt.Fprintf(w, `{"data":{"pid":%d}}`, pid)
		case strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
			pid, _ := strconv.Atoi(r.URL.Query().Get("pid"))
			b, _ := json.Marshal(map[string]any{"data": map[string]any{"exited": 1, "exitcode": exits[pid], "out-data": outs[pid]}})
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	})
}

func (g *fakeGuest) ran(marker string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, s := range g.scripts {
		if strings.Contains(s, marker) {
			n++
		}
	}
	return n
}

// scanOutput is a collector run that finds the web container on image img.
func scanOutput(img string) string {
	return "@@SECTION family\napt\n@@SECTION containers\n" +
		webID + "\t/web\tnginx:1.27\t" + img + "\trunning\tsite\tweb\tfalse\t\tbridge\tnull\t\t/srv/site\t/srv/site/compose.yml\t\t1\n" +
		"@@SECTION container_images\n" + img + "\t[\"nginx:1.27\"]\t[]\tlinux/amd64\t\t\t\n@@SECTION end\n"
}

type containerEnv struct {
	r     *Runner
	st    *store.Store
	guest *fakeGuest
	scan  int64
}

func newContainerEnv(t *testing.T) *containerEnv {
	t.Helper()
	oldWait, oldPoll := healthWait, healthPoll
	healthWait, healthPoll = 200*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { healthWait, healthPoll = oldWait, oldPoll })

	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SyncHosts(ctx, []store.Host{{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "docker1", Status: "running"}}); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, "containers", ContainersDiscover)

	g := &fakeGuest{}
	ts := httptest.NewServer(g.handler())
	t.Cleanup(ts.Close)
	pc, err := pve.New(ts.URL, "u@pve!t", "s", false, "")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := remote.NewRunner(pc, "root", filepath.Join(dir, "id"), "", st)
	if err != nil {
		t.Fatal(err)
	}

	scan := scanHost(t, st, "qemu/101", "debian")
	if err := st.PutImages(ctx, []store.ContainerImage{{ID: oldImg, RepoTags: []string{"nginx:1.27"}}, {ID: dbImg, RepoTags: []string{"postgres:latest"}}}); err != nil {
		t.Fatal(err)
	}
	compose := func(c store.Container) store.Container {
		c.ComposeDir, c.ComposeFiles = "/srv/"+c.Project, []string{"/srv/" + c.Project + "/compose.yml"}
		return c
	}
	if err := st.PutContainers(ctx, scan, []store.Container{
		compose(store.Container{ID: webID, Name: "web", ImageRef: "nginx:1.27", ImageID: oldImg, State: "running", Project: "site", Service: "web",
			UpdateStatus: containers.StatusOutdated, UpdateClass: containers.ClassOffShelf}),
		compose(store.Container{ID: dbID, Name: "db", ImageRef: "postgres:latest", ImageID: dbImg, State: "running", Project: "site", Service: "db",
			UpdateStatus: containers.StatusOutdated, UpdateClass: containers.ClassOffShelf}),
		{ID: oldID, Name: "old-app-1", ImageRef: "redis:7", ImageID: dbImg, State: "exited", Project: "gone", Service: "app",
			ComposeDir: "/srv/gone", ComposeFiles: []string{"/srv/gone/compose.yml"}, ComposeMissing: true,
			UpdateStatus: containers.StatusOutdated, UpdateClass: containers.ClassOffShelf},
		{ID: selfID, Name: "labrat", ImageRef: "ghcr.io/mpreissner/labrat:latest", ImageID: dbImg, State: "running", UpdateClass: containers.ClassCustom},
	}); err != nil {
		t.Fatal(err)
	}
	return &containerEnv{r: New(st, pc, rr, nil), st: st, guest: g, scan: scan}
}

func (e *containerEnv) enqueue(t *testing.T, kind string, opts Options) (*store.Job, error) {
	t.Helper()
	ctx := context.Background()
	id, err := e.r.Enqueue(ctx, "qemu/101", kind, opts)
	if err != nil {
		return nil, err
	}
	drain(e.r)
	j, err := e.st.Job(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return j, nil
}

func (e *containerEnv) finish(t *testing.T, j *store.Job, err error) {
	t.Helper()
	status := "ok"
	var je *jobError
	if errors.As(err, &je) {
		status = je.status
	} else if err != nil {
		status = "failed"
	}
	if ferr := e.st.FinishJob(context.Background(), j.ID, status, fmt.Sprint(err)); ferr != nil {
		t.Fatal(ferr)
	}
}

func isDegraded(err error) bool {
	var je *jobError
	return errors.As(err, &je) && je.status == "degraded"
}

func TestContainerEnqueueGuards(t *testing.T) {
	e := newContainerEnv(t)
	for _, tc := range []struct {
		name, kind string
		opts       Options
		want       string
	}{
		{"nothing selected", KindContainerUpdate, Options{}, "no containers selected"},
		{"unknown container", KindContainerUpdate, Options{Containers: []ContainerChange{{ID: "nope"}}}, "not in the latest scan"},
		{"leftover", KindContainerUpdate, Options{Containers: []ContainerChange{{ID: oldID}}}, "compose files are gone"},
		{"custom", KindContainerUpdate, Options{Containers: []ContainerChange{{ID: selfID}}}, "own container"},
		{"stale scan", KindContainerUpdate, Options{ScanID: e.scan + 100, Containers: []ContainerChange{{ID: webID}}}, ErrScanChanged.Error()},
		{"remove self", KindContainerRemove, Options{Containers: []ContainerChange{{ID: selfID}}}, "own container"},
		{"remove running unconfirmed", KindContainerRemove, Options{Containers: []ContainerChange{{ID: webID}}}, "type its name"},
		{"remove running wrong name", KindContainerRemove, Options{ConfirmName: "db", Containers: []ContainerChange{{ID: webID}}}, "type its name"},
		{"remove two running", KindContainerRemove, Options{ConfirmName: "web", Containers: []ContainerChange{{ID: webID}, {ID: dbID}}}, "one at a time"},
		{"rollback without source", KindContainerRollback, Options{}, "name the container update"},
	} {
		if _, err := e.enqueue(t, tc.kind, tc.opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}

	// Bulk update skips the stateful container on latest and the leftover.
	j, err := e.enqueue(t, KindContainerUpdate, Options{AllEligible: true})
	if err != nil {
		t.Fatal(err)
	}
	o := ParseOptions(j.Options)
	if len(o.Containers) != 1 || o.Containers[0].Name != "web" || o.Containers[0].Dir != "/srv/site" || o.AllEligible || o.ScanID != e.scan {
		t.Fatalf("bulk froze %+v", o)
	}
	e.finish(t, j, nil)

	// An exited leftover is removed without confirmation; a running one
	// with its name.
	j, err = e.enqueue(t, KindContainerRemove, Options{Containers: []ContainerChange{{ID: oldID}}})
	if err != nil {
		t.Fatal(err)
	}
	e.finish(t, j, nil)
	if _, err := e.enqueue(t, KindContainerRemove, Options{ConfirmName: "web", Containers: []ContainerChange{{ID: webID}, {ID: oldID}}}); err != nil {
		t.Fatal(err)
	}
}

// An update records the old image, ends degraded when a container does not
// come back, and a rollback restores the old image.
func TestContainerUpdateAndRollback(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)
	healthy := false
	current := oldImg
	e.guest.reply = func(s string) (string, int) {
		switch {
		case strings.Contains(s, "@@SECTION"): // the collector
			return scanOutput(current), 0
		case strings.Contains(s, "docker tag "):
			current = oldImg
			return "labrat: rolled back\n", 0
		case strings.Contains(s, "@@OLD"):
			current = newImg
			return "labrat: updating site: web\n@@OLD /web " + oldImg + "\nPulled\n", 0
		case strings.Contains(s, "labrat: compose is"):
			return "labrat: compose is docker compose\n", 0
		case strings.Contains(s, "{{.State.Status}}"):
			if healthy {
				return "web\trunning\thealthy\n", 0
			}
			return "web\trunning\tunhealthy\n", 0
		}
		return "", 0
	}

	j, err := e.enqueue(t, KindContainerUpdate, Options{NoSnapshot: true, Containers: []ContainerChange{{ID: webID}}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := e.st.Host(ctx, "qemu/101")
	err = e.r.containerUpdate(ctx, j, h, ParseOptions(j.Options))
	if !isDegraded(err) || !strings.Contains(err.Error(), "web (running unhealthy)") || !strings.Contains(err.Error(), "roll back containers") {
		t.Fatalf("update err = %v, want degraded with web unhealthy", err)
	}
	if e.guest.ran("labrat: compose is") != 1 || e.guest.ran("@@OLD") != 1 {
		t.Errorf("want one preflight and one update script, got %d and %d", e.guest.ran("labrat: compose is"), e.guest.ran("@@OLD"))
	}
	o := jobOptions(t, e.st, j.ID)
	if c := o.Containers[0]; c.OldImage != oldImg || c.NewImage != newImg {
		t.Fatalf("recorded %+v, want old %s new %s", c, oldImg, newImg)
	}
	e.finish(t, j, err)

	// Rollback: the update must be finished and on this host.
	if _, err := e.enqueue(t, KindContainerRollback, Options{FromJob: j.ID + 100}); err == nil {
		t.Fatal("rollback from a missing job was accepted")
	}
	healthy = true
	rb, err := e.enqueue(t, KindContainerRollback, Options{FromJob: j.ID})
	if err != nil {
		t.Fatal(err)
	}
	h, _ = e.st.Host(ctx, "qemu/101")
	if err := e.r.containerRollback(ctx, rb, h, ParseOptions(rb.Options)); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if e.guest.ran("docker tag '"+oldImg+"' 'nginx:1.27'") != 1 {
		t.Error("rollback did not retag the old image")
	}
	if current != oldImg {
		t.Error("web is not back on the old image")
	}
}

func TestContainerRemove(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)
	e.guest.reply = func(s string) (string, int) {
		switch {
		case strings.Contains(s, "@@SECTION"):
			return scanOutput(oldImg), 0
		case strings.Contains(s, "docker rm -f"):
			return "@@REMOVED old-app-1\n", 0
		}
		return "", 0
	}
	j, err := e.enqueue(t, KindContainerRemove, Options{NoSnapshot: true, RemoveImages: true, Containers: []ContainerChange{{ID: oldID}}})
	if err != nil {
		t.Fatal(err)
	}
	h, _ := e.st.Host(ctx, "qemu/101")
	if err := e.r.containerRemove(ctx, j, h, ParseOptions(j.Options)); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if e.guest.ran("docker rm -f '"+oldID+"'") != 1 || e.guest.ran("docker image rm") != 1 {
		t.Error("remove script did not remove the container and its image")
	}
	if e.guest.ran("volume") != 0 {
		t.Error("remove touched volumes")
	}
}
