package patch

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/store"
)

func TestEnqueueGuards(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "web01", Status: "running"},
		{ID: "lxc/200", Kind: "lxc", Node: "pve1", VMID: 200, Name: "fw", Status: "running", Tags: "labrat-ignore"},
		{ID: "node/pve1", Kind: "node", Node: "pve1", Name: "pve1", Status: "online"},
	}); err != nil {
		t.Fatal(err)
	}
	r := New(st, nil, nil, nil) // not started: jobs stay queued

	cases := []struct {
		host, kind string
		opts       Options
		wantErr    string
	}{
		{"lxc/200", KindApply, Options{}, "out of scope"},
		{"node/pve1", KindApply, Options{}, "node name"},
		{"node/pve1", KindRollback, Options{}, "cannot be rolled back"},
		{"qemu/101", KindApply, Options{Reboot: "sometimes"}, "invalid reboot policy"},
		{"qemu/101", "format-disk", Options{}, "unknown job kind"},
		{"qemu/999", KindScan, Options{}, "not found"},
	}
	for _, c := range cases {
		_, err := r.Enqueue(ctx, c.host, c.kind, c.opts)
		if err == nil || !strings.Contains(err.Error(), c.wantErr) {
			t.Errorf("Enqueue(%s,%s) err=%v, want %q", c.host, c.kind, err, c.wantErr)
		}
	}

	if _, err := r.Enqueue(ctx, "node/pve1", KindApply, Options{ConfirmName: "pve1"}); err != nil {
		t.Fatalf("confirmed node apply: %v", err)
	}
	if _, err := r.Enqueue(ctx, "node/pve1", KindScan, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second job on busy host: %v, want ErrBusy", err)
	}
	id, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{})
	if err != nil {
		t.Fatal(err)
	}
	j, err := st.Job(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(j.Options, `"reboot":"never"`) {
		t.Errorf("default reboot policy not recorded: %s", j.Options)
	}
}

func TestReviewQueue(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "web01", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	r := New(st, nil, nil, nil) // not started: jobs stay queued

	// A review goes on the review queue, not the job queue.
	rid, err := r.Enqueue(ctx, "qemu/101", KindReview, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.reviews) != 1 || len(r.queue) != 0 {
		t.Fatalf("review queue=%d job queue=%d, want 1 and 0", len(r.reviews), len(r.queue))
	}
	// A second review is still refused.
	if _, err := r.Enqueue(ctx, "qemu/101", KindReview, Options{}); !errors.Is(err, ErrBusy) {
		t.Fatalf("second review: %v, want ErrBusy", err)
	}

	// A queued review gives way to a scan.
	sid, err := r.Enqueue(ctx, "qemu/101", KindScan, Options{})
	if err != nil {
		t.Fatalf("scan over queued review: %v", err)
	}
	j, _ := st.Job(ctx, rid)
	if j.Status != "failed" || !strings.Contains(j.Error, "superseded") {
		t.Errorf("queued review = %s %q, want failed/superseded", j.Status, j.Error)
	}
	// The cancelled review is not claimed when its turn comes.
	if ok, _ := st.ClaimJob(ctx, rid); ok {
		t.Error("cancelled review was claimed")
	}

	// A running review still blocks other jobs.
	_ = st.FinishJob(ctx, sid, "ok", "")
	rid, err = r.Enqueue(ctx, "qemu/101", KindReview, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.ClaimJob(ctx, rid); !ok {
		t.Fatal("could not claim queued review")
	}
	if _, err := r.Enqueue(ctx, "qemu/101", KindScan, Options{}); !errors.Is(err, ErrReviewRunning) || !errors.Is(err, ErrBusy) {
		t.Fatalf("scan over running review: %v, want ErrReviewRunning", err)
	}
	// Confirmed, the scan cancels the running review.
	if _, err := r.Enqueue(ctx, "qemu/101", KindScan, Options{CancelReview: true}); err != nil {
		t.Fatalf("confirmed scan over running review: %v", err)
	}
	// The review's worker finishing late does not overwrite the cancellation.
	_ = st.FinishJob(ctx, rid, "ok", "")
	j, _ = st.Job(ctx, rid)
	if j.Status != "failed" || j.Error != "cancelled: superseded by a scan job" {
		t.Errorf("running review = %s %q, want failed/cancelled", j.Status, j.Error)
	}
}

func TestAutoReview(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "web01", Status: "running"},
		{ID: "qemu/102", Kind: "qemu", Node: "pve1", VMID: 102, Name: "web02", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	scan := func(host string, updates int) {
		id, err := st.StartScan(ctx, host)
		if err != nil {
			t.Fatal(err)
		}
		res := &store.ScanResult{Scan: store.Scan{ID: id, HostID: host, Status: "ok", Platform: "debian"}}
		for range updates {
			res.Updates = append(res.Updates, store.Update{Name: "vim", Action: "upgrade", Jump: "patch"})
		}
		if err := st.FinishScan(ctx, res); err != nil {
			t.Fatal(err)
		}
	}
	scan("qemu/101", 2)
	scan("qemu/102", 0)
	r := New(st, nil, nil, nil)

	// Off by default.
	r.autoReview(ctx, 0, "qemu/101")
	if len(r.reviews) != 0 {
		t.Fatal("review queued with auto-review off")
	}
	_ = st.SetSetting(ctx, "llm_auto", "1")
	_ = st.SetSetting(ctx, "llm_provider", "openai")
	r.autoReview(ctx, 0, "qemu/102") // nothing to review
	if len(r.reviews) != 0 {
		t.Fatal("review queued for a host with no updates")
	}
	r.autoReview(ctx, 0, "qemu/101")
	if len(r.reviews) != 1 {
		t.Fatalf("review queue=%d, want 1", len(r.reviews))
	}
	if j, ok := st.ActiveJob(ctx, "qemu/101"); !ok || j.Kind != KindReview {
		t.Fatalf("active job = %+v, want a queued review", j)
	}
}

func TestScanDue(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "fresh", Status: "running"},
		{ID: "qemu/102", Kind: "qemu", Node: "pve1", VMID: 102, Name: "never", Status: "running"},
		{ID: "qemu/103", Kind: "qemu", Node: "pve1", VMID: 103, Name: "failed", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	// 101 finished a scan just now; 103 just failed one. Both count as recent.
	id, _ := st.StartScan(ctx, "qemu/101")
	_ = st.FinishScan(ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: "qemu/101", Status: "ok", Platform: "debian"}})
	id, _ = st.StartScan(ctx, "qemu/103")
	_ = st.FailScan(ctx, id, "unreachable")

	r := New(st, nil, nil, nil) // not started: jobs stay queued
	n, err := r.ScanDue(ctx, true, 6*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("ScanDue queued %d, want 1", n)
	}
	if _, ok := st.ActiveJob(ctx, "qemu/102"); !ok {
		t.Error("never-scanned host was not queued")
	}
	if _, ok := st.ActiveJob(ctx, "qemu/101"); ok {
		t.Error("recently scanned host was queued")
	}
	// A manual "scan all" still covers every idle host.
	if n, _ := r.ScanAll(ctx, false); n != 2 {
		t.Fatalf("ScanAll queued %d, want 2", n)
	}
}

func TestAutoReviewReuse(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "web01", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.SetSetting(ctx, "llm_auto", "1")
	_ = st.SetSetting(ctx, "llm_provider", "openai")
	_ = st.SetSetting(ctx, "llm_mode", "host")
	scan := func(updates ...store.Update) int64 {
		id, err := st.StartScan(ctx, "qemu/101")
		if err != nil {
			t.Fatal(err)
		}
		if err := st.FinishScan(ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: "qemu/101", Status: "ok", Platform: "debian"}, Updates: updates}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	vim := store.Update{Name: "vim", Installed: "9.0.1", Candidate: "9.0.2", Action: "upgrade", Jump: "patch"}
	curl := store.Update{Name: "curl", Installed: "8.1", Candidate: "8.2", Action: "upgrade", Jump: "minor"}
	first := scan(curl, vim)
	_ = st.SetLLMReview(ctx, first, `{"risk":"low"}`)
	r := New(st, nil, nil, nil)

	// Same updates, in another order: the review is copied, no job queued.
	second := scan(vim, curl)
	r.autoReview(ctx, 0, "qemu/101")
	if len(r.reviews) != 0 {
		t.Fatal("review queued although updates are unchanged")
	}
	if sc, _ := st.Scan(ctx, second); sc.LLMReview != `{"risk":"low"}` {
		t.Fatalf("review not reused: %q", sc.LLMReview)
	}

	// A new candidate version needs a fresh review.
	vim.Candidate = "9.0.3"
	scan(vim, curl)
	r.autoReview(ctx, 0, "qemu/101")
	if len(r.reviews) != 1 {
		t.Fatalf("review queue=%d, want 1 after updates changed", len(r.reviews))
	}
}
