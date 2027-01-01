package patch

import (
	"context"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/store"
)

func setHostname(t *testing.T, name string) {
	t.Helper()
	old := hostname
	hostname = func() (string, error) { return name, nil }
	t.Cleanup(func() { hostname = old })
}

func TestSelfCandidate(t *testing.T) {
	for name, want := range map[string]string{
		"94486e1981a5":  "94486e1981a5",
		"94486E1981A5":  "",
		"labrat":        "",
		"94486e1981a":   "",
		"94486e1981a5b": "",
	} {
		setHostname(t, name)
		if got := selfCandidate(); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
}

func TestDetectSelf(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)

	// Not in a container: no host, and a note saying why.
	setHostname(t, "mac")
	e.r.LoadSelf(ctx)
	if s := e.r.Self(); s.HostID != "" || !strings.Contains(s.Note, "not appear to run in a container") {
		t.Fatalf("outside a container: %+v", s)
	}

	// A hostname matching a non-labrat container does not count.
	setHostname(t, webID[:12])
	e.r.LoadSelf(ctx)
	if s := e.r.Self(); s.HostID != "" || !strings.Contains(s.Note, "no scanned host") {
		t.Fatalf("web container matched: %+v", s)
	}

	// The labrat container's short ID finds the host and is stored.
	setHostname(t, selfID[:12])
	e.r.LoadSelf(ctx)
	s := e.r.Self()
	if s.HostID != "qemu/101" || s.ContainerID != selfID || s.Override {
		t.Fatalf("detect: %+v", s)
	}
	if e.st.Setting(ctx, SettingSelfHost) != "qemu/101" || e.st.Setting(ctx, SettingSelfContainer) != selfID {
		t.Fatal("self not stored")
	}
	if !e.r.IsSelfHost("qemu/101") || e.r.IsSelfHost("qemu/102") {
		t.Fatal("IsSelfHost")
	}

	// A restart knows the answer from settings before detecting again.
	r2 := New(e.st, nil, nil, nil)
	setHostname(t, "mac")
	r2.LoadSelf(ctx)
	if s := r2.Self(); s.HostID != "qemu/101" {
		t.Fatalf("restart forgot: %+v", s)
	}

	// Two hosts running a labrat container with that ID: no self host.
	setHostname(t, selfID[:12])
	if err := e.st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "docker1", Status: "running"},
		{ID: "lxc/129", Kind: "lxc", Node: "pve1", VMID: 129, Name: "labrat", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	scan := scanHost(t, e.st, "lxc/129", "debian")
	if err := e.st.PutContainers(ctx, scan, []store.Container{
		{ID: selfID, Name: "labrat", ImageRef: "localhost/lr:dev", ImageID: dbImg, State: "running", Runtime: collect.RuntimePodman},
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.PutImages(ctx, []store.ContainerImage{{ID: dbImg, RepoTags: []string{"postgres:latest"}, Title: "labrat"}}); err != nil {
		t.Fatal(err)
	}
	e.r.DetectSelf(ctx)
	if s := e.r.Self(); s.HostID != "" || !strings.Contains(s.Note, "more than one host") {
		t.Fatalf("two matches: %+v", s)
	}

	// The override decides.
	_ = e.st.SetSetting(ctx, SettingSelfOverride, "lxc/129")
	e.r.DetectSelf(ctx)
	if s := e.r.Self(); s.HostID != "lxc/129" || !s.Override || s.ContainerID != selfID {
		t.Fatalf("override: %+v", s)
	}
}

func TestSelfHostGuards(t *testing.T) {
	ctx := context.Background()
	e := newContainerEnv(t)
	setHostname(t, selfID[:12])
	e.r.LoadSelf(ctx)
	if !e.r.IsSelfHost("qemu/101") {
		t.Fatal("self host not found")
	}

	if _, err := e.r.Enqueue(ctx, "qemu/101", KindRollback, Options{}); err == nil || err.Error() != SelfRollbackReason {
		t.Errorf("rollback: %v", err)
	}
	h, _ := e.st.Host(ctx, "qemu/101")
	if err := e.r.reboot(ctx, 0, h); err == nil || err.Error() != SelfRebootReason {
		t.Errorf("reboot: %v", err)
	}
	if err := e.r.rollback(ctx, &store.Job{}, h, Options{}); err == nil || err.Error() != SelfRollbackReason {
		t.Errorf("rollback step: %v", err)
	}
	if got := hostLabel(h); got != "VM 101" {
		t.Errorf("label %q", got)
	}

	// The detected self container is refused even without a labrat image.
	if err := e.st.PutImages(ctx, []store.ContainerImage{{ID: dbImg, RepoTags: []string{"postgres:latest"}, Title: "labrat"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.enqueue(t, KindContainerRemove, Options{Containers: []ContainerChange{{ID: selfID}}}); err == nil || !strings.Contains(err.Error(), SelfContainerReason) {
		t.Errorf("self container remove: %v", err)
	}
}

func TestPodmanUpdatesOff(t *testing.T) {
	c := store.Container{Name: "app", ImageRef: "nginx:1.27", Runtime: collect.RuntimePodman,
		UpdateStatus: containers.StatusOutdated, UpdateClass: containers.ClassOffShelf}
	if e := ContainerEligibility(c, false); e.OK || !e.Manual || e.Reason != PodmanReason {
		t.Errorf("update: %+v", e)
	}
	if e := BumpEligibility(c, false, containers.BumpPatch); e.OK || e.Reason != PodmanReason {
		t.Errorf("bump: %+v", e)
	}
	self := store.Container{Name: "labrat", ImageRef: "ghcr.io/mpreissner/labrat:0.1", Runtime: collect.RuntimePodman}
	if e := ContainerEligibility(self, false); e.OK || e.Reason != SelfContainerReason {
		t.Errorf("self: %+v", e)
	}

	// Enqueue refuses a podman container job, remove included.
	ctx := context.Background()
	e := newContainerEnv(t)
	scan := scanHost(t, e.st, "qemu/101", "debian")
	if err := e.st.PutContainers(ctx, scan, []store.Container{
		{ID: webID, Name: "web", ImageRef: "nginx:1.27", ImageID: oldImg, State: "exited", Runtime: collect.RuntimePodman,
			UpdateStatus: containers.StatusOutdated, UpdateClass: containers.ClassOffShelf},
	}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{KindContainerUpdate, KindContainerRemove} {
		if _, err := e.enqueue(t, kind, Options{Containers: []ContainerChange{{ID: webID}}}); err == nil || !strings.Contains(err.Error(), PodmanReason) {
			t.Errorf("%s: %v", kind, err)
		}
	}
}
