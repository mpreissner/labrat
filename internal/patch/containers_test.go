package patch

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/containers"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

func TestScanContainers(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{{ID: "lxc/300", Kind: "lxc", Node: "pve1", VMID: 300, Name: "docker1", Status: "running"}}); err != nil {
		t.Fatal(err)
	}
	r := New(st, nil, nil, nil)
	jobID, err := st.CreateJob(ctx, "lxc/300", KindScan, Options{})
	if err != nil {
		t.Fatal(err)
	}
	img1, img2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	cr := &collect.Result{
		Docker: true,
		Containers: []collect.Container{
			{ID: "a", Name: "web", ImageRef: "nginx:1.27", ImageID: img1, State: "running", Project: "site", Service: "web"},
			{ID: "b", Name: "web2", ImageRef: "nginx:1.27", ImageID: img1, State: "exited"},
			{ID: "c", Name: "db", ImageRef: "postgres:17", ImageID: img2, State: "running"},
		},
		Images: []collect.Image{{ID: img1, RepoTags: []string{"nginx:1.27"}}}, // img2 missing: removed between docker calls
	}
	tgt := remote.Target{Kind: "lxc", Node: "pve1", VMID: 300}
	scan := func() (int64, []string) {
		t.Helper()
		id, err := st.StartScan(ctx, "lxc/300")
		if err != nil {
			t.Fatal(err)
		}
		return id, r.scanContainers(ctx, jobID, id, tgt, cr)
	}

	// off: nothing recorded
	_ = st.SetSetting(ctx, "containers", ContainersOff)
	id, w := scan()
	if cs, _ := st.Containers(ctx, id); len(cs) != 0 || len(w) != 0 {
		t.Fatalf("off: containers=%v warnings=%v", cs, w)
	}

	// discover: containers and both images recorded, no SBOM attempted
	_ = st.SetSetting(ctx, "containers", ContainersDiscover)
	id, w = scan()
	cs, err := st.Containers(ctx, id)
	if err != nil || len(cs) != 3 {
		t.Fatalf("discover: %v %v", cs, err)
	}
	if cs[0].Name != "db" || cs[2].Project != "site" || cs[0].UpdateStatus != containers.StatusUnknown {
		t.Errorf("discover: unexpected rows %+v", cs)
	}
	if len(w) != 0 {
		t.Errorf("discover: warnings %v", w)
	}
	if _, ok := st.ImageState(ctx, img2); !ok {
		t.Error("image missing from docker image inspect was not recorded")
	}

	// full without trivy: images that already have SBOMs are reported unmatched
	_ = st.SetSetting(ctx, "containers", "")
	_ = st.SetImageSBOM(ctx, img1, []byte("x"), "")
	_ = st.SetImageSBOM(ctx, img2, []byte("x"), "")
	cr.ContainerError = "podman is not supported yet"
	_, w = scan()
	joined := strings.Join(w, "\n")
	for _, want := range []string{"podman is not supported yet", "trivy is not available"} {
		if !strings.Contains(joined, want) {
			t.Errorf("full: warnings %q missing %q", joined, want)
		}
	}

	// not a Docker host: nothing to do
	cr.Docker = false
	if _, w = scan(); len(w) != 0 {
		t.Errorf("no docker: warnings %v", w)
	}
}

func TestContainerSettings(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r := New(st, nil, nil, nil)
	if r.ContainerMode(ctx) != ContainersFull || r.TrivyImage(ctx) != containers.DefaultTrivyImage {
		t.Fatal("defaults")
	}
	_ = st.SetSetting(ctx, "containers", "bogus")
	_ = st.SetSetting(ctx, "trivy_image", "x; rm -rf /")
	if r.ContainerMode(ctx) != ContainersFull || r.TrivyImage(ctx) != containers.DefaultTrivyImage {
		t.Fatal("invalid settings must fall back to defaults")
	}
	_ = st.SetSetting(ctx, "trivy_image", "registry.lan/trivy:1")
	if r.TrivyImage(ctx) != "registry.lan/trivy:1" {
		t.Fatal("custom trivy image ignored")
	}
}
