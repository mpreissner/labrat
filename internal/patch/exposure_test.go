package patch

import (
	"context"
	"math"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

func TestScanExposure(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "lxc/300", Kind: "lxc", Node: "pve1", VMID: 300, Name: "docker1", Status: "running"},
		{ID: "qemu/301", Kind: "qemu", Node: "pve1", VMID: 301, Name: "docker2", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	r := New(st, nil, nil, nil)
	img := "sha256:" + strings.Repeat("1", 64)

	if err := st.PutImages(ctx, []store.ContainerImage{{ID: img}}); err != nil {
		t.Fatal(err)
	}
	// the same CVE in two packages of the image is one finding
	if err := st.SetImageMatch(ctx, img, "debian 12", []store.ImageVuln{
		{VulnID: "CVE-2099-0001", Pkg: "libssl3", Severity: "critical", CVSSScore: 9.8, Fixed: "3.0.15"},
		{VulnID: "CVE-2099-0001", Pkg: "openssl", Severity: "critical", CVSSScore: 9.8},
		{VulnID: "CVE-2099-0002", Pkg: "zlib", Severity: "medium"},
	}); err != nil {
		t.Fatal(err)
	}

	_ = st.PutEPSS(ctx, "CVE-2099-0001", 0.4, 0.9)
	_ = st.PutEPSS(ctx, "CVE-2099-0002", 0.2, 0.8)

	finish := func(hostID string, privileged bool, cs []store.Container) int64 {
		t.Helper()
		id, err := st.StartScan(ctx, hostID)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutContainers(ctx, id, cs); err != nil {
			t.Fatal(err)
		}
		if err := st.FinishScan(ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: hostID, Status: "ok", Privileged: privileged}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	other := finish("qemu/301", false, []store.Container{{ID: "x", Name: "cache", ImageRef: "nginx:1", ImageID: img, State: "exited"}})
	id := finish("lxc/300", true, []store.Container{{ID: "a", Name: "agent", ImageRef: "nginx:1", ImageID: img, State: "running", Escape: []string{"docker-sock"}}})

	jobID, _ := st.CreateJob(ctx, "lxc/300", KindScan, Options{})
	r.refreshExposure(ctx, jobID, id, &collect.Result{Containers: []collect.Container{{ImageID: img}}})

	sc, err := st.Scan(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	e := risk.ParseExposure(sc.Exposure)
	// EPSS 0.4 + 0.2, × 1.5 escape-prone
	if math.Abs(sc.ExposureValue-0.9) > 1e-9 || sc.ExposureBand != "medium" || sc.ExposureValue != e.Expected {
		t.Fatalf("exposure %v %s %+v", sc.ExposureValue, sc.ExposureBand, e)
	}
	if e.Containers.Total() != 2 || e.Containers.Fixable != 1 || len(e.EscapeProne) != 1 || !e.PrivilegedLXC {
		t.Errorf("exposure facts %+v", e)
	}

	// the other host running the image was refreshed too: stopped counts half
	o, _ := st.Scan(ctx, other)
	if math.Abs(o.ExposureValue-0.3) > 1e-9 || o.ExposureBand != "low" {
		t.Errorf("other host exposure %v %s", o.ExposureValue, o.ExposureBand)
	}

	// startup backfill yields the same result
	_ = st.SetScanExposure(ctx, id, 0, "", "{}")
	r.RefreshAllExposure(ctx)
	if sc, _ = st.Scan(ctx, id); math.Abs(sc.ExposureValue-0.9) > 1e-9 {
		t.Errorf("backfill exposure %v", sc.ExposureValue)
	}
}
