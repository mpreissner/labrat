package patch

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/store"
)

func setsEnv(t *testing.T) (*Runner, *store.Store, int64) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SyncHosts(ctx, []store.Host{
		{ID: "qemu/101", Kind: "qemu", Node: "pve1", VMID: 101, Name: "web01", Status: "running"},
	}); err != nil {
		t.Fatal(err)
	}
	return New(st, nil, nil, nil), st, scanHost(t, st, "qemu/101", "debian",
		store.Update{Name: "openssl", Installed: "1", Candidate: "2", Action: "upgrade", Category: "Debian-Security"},
		store.Update{Name: "vim", Installed: "1", Candidate: "2", Action: "upgrade"},
	)
}

func scanHost(t *testing.T, st *store.Store, host, platform string, ups ...store.Update) int64 {
	t.Helper()
	ctx := context.Background()
	id, err := st.StartScan(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FinishScan(ctx, &store.ScanResult{Scan: store.Scan{ID: id, HostID: host, Status: "ok", Platform: platform}, Updates: ups}); err != nil {
		t.Fatal(err)
	}
	return id
}

func jobOptions(t *testing.T, st *store.Store, id int64) Options {
	t.Helper()
	j, err := st.Job(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ParseOptions(j.Options)
}

func TestApplyFreezesSet(t *testing.T) {
	ctx := context.Background()
	r, st, scan := setsEnv(t)

	id, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetSecurity, ScanID: scan})
	if err != nil {
		t.Fatal(err)
	}
	o := jobOptions(t, st, id)
	if o.Set != "security" || o.ScanID != scan || strings.Join(o.Packages, ",") != "openssl" {
		t.Fatalf("frozen options = %+v", o)
	}
	if s := o.Summary(); !strings.Contains(s, "security") || !strings.Contains(s, "1 package") {
		t.Errorf("summary %q", s)
	}
	_ = st.FinishJob(ctx, id, "cancelled", "")

	// All never freezes a list, even if a scan ID is passed.
	id, _ = r.Enqueue(ctx, "qemu/101", KindApply, Options{ScanID: scan})
	if o := jobOptions(t, st, id); o.Set != "all" || o.Packages != nil || o.ScanID != 0 {
		t.Fatalf("all options = %+v", o)
	}
	_ = st.FinishJob(ctx, id, "cancelled", "")

	if _, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: "bogus"}); err == nil {
		t.Error("unknown set accepted")
	}
	if _, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetFeature, ScanID: scan + 7}); !errors.Is(err, ErrScanChanged) {
		t.Errorf("stale scan: %v, want ErrScanChanged", err)
	}

	// Repeated rows (multi-arch, or scans stored before dnf duplicates were
	// dropped) freeze each name once.
	dup := store.Update{Name: "glibc", Installed: "1", Candidate: "2", Action: "upgrade", Category: "security"}
	scan = scanHost(t, st, "qemu/101", "ol", dup, dup)
	id, _ = r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetSecurity, ScanID: scan})
	if o := jobOptions(t, st, id); strings.Join(o.Packages, ",") != "glibc" {
		t.Fatalf("duplicate rows froze %v", o.Packages)
	}
	_ = st.FinishJob(ctx, id, "cancelled", "")

	// A set that is empty is refused rather than run as a no-op.
	scanHost(t, st, "qemu/101", "debian", store.Update{Name: "vim", Installed: "1", Candidate: "2", Action: "upgrade"})
	if _, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetSecurity}); err == nil || !strings.Contains(err.Error(), "no pending security") {
		t.Errorf("empty set: %v", err)
	}

	// Alpine applies everything or nothing.
	scanHost(t, st, "qemu/101", "alpine", store.Update{Name: "musl", Installed: "1", Candidate: "2", Action: "upgrade", Category: "security"})
	if _, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetSecurity}); err == nil || !strings.Contains(err.Error(), "alpine") {
		t.Errorf("alpine subset: %v", err)
	}
}

// An apply that is refused leaves a running review alone.
func TestRejectedApplyKeepsReview(t *testing.T) {
	ctx := context.Background()
	r, st, scan := setsEnv(t)
	rid, _ := st.CreateJob(ctx, "qemu/101", KindReview, Options{})
	_ = st.StartJob(ctx, rid)

	if _, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetSecurity, ScanID: scan + 5, CancelReview: true}); !errors.Is(err, ErrScanChanged) {
		t.Fatalf("err = %v, want ErrScanChanged", err)
	}
	if j, _ := st.Job(ctx, rid); j.Status != "running" {
		t.Fatalf("review %s after a refused apply", j.Status)
	}
	if _, err := r.Enqueue(ctx, "qemu/101", KindApply, Options{Set: store.SetSecurity, CancelReview: true}); err != nil {
		t.Fatal(err)
	}
	if j, _ := st.Job(ctx, rid); j.Status != "failed" || !strings.Contains(j.Error, "superseded") {
		t.Fatalf("review %s after an accepted apply", j.Status)
	}
}

func TestStillPending(t *testing.T) {
	keep, gone := stillPending([]string{"openssl", "vim", "curl"}, []collect.Update{{Name: "curl"}, {Name: "openssl"}, {Name: "zsh"}})
	if strings.Join(keep, ",") != "openssl,curl" || strings.Join(gone, ",") != "vim" {
		t.Fatalf("keep=%v gone=%v", keep, gone)
	}
}

func drain(r *Runner) (ids []int64) {
	for {
		select {
		case id := <-r.queue:
			ids = append(ids, id)
		default:
			return ids
		}
	}
}

func queued(id int64) *store.Job { return &store.Job{ID: id, Status: "queued"} }

func TestNodeSlots(t *testing.T) {
	ctx := context.Background()
	r, st, _ := setsEnv(t)

	// Limit 1: the first pve1 job runs, the next two wait; pve2 is independent.
	if !r.acquire(ctx, queued(1), "pve1", false) {
		t.Fatal("first job on pve1 parked")
	}
	if r.acquire(ctx, queued(2), "pve1", false) || r.acquire(ctx, queued(3), "pve1", false) {
		t.Fatal("second job on pve1 ran")
	}
	if !r.acquire(ctx, queued(4), "pve2", false) {
		t.Fatal("pve2 blocked by pve1")
	}
	if w := r.Waiting(); len(w) != 2 || w[2] != "pve1" || w[3] != "pve1" {
		t.Fatalf("waiting = %v", w)
	}

	// Releasing requeues the head of the line, whose slot is reserved.
	r.release(ctx, "pve1", false)
	if got := drain(r); len(got) != 1 || got[0] != 2 {
		t.Fatalf("requeued %v, want [2]", got)
	}
	if !r.acquire(ctx, queued(2), "pve1", false) {
		t.Fatal("reserved job parked again")
	}
	// A newcomer does not jump the queue while job 3 waits.
	if r.acquire(ctx, queued(5), "pve1", false) {
		t.Fatal("newcomer jumped the queue")
	}

	// Raising the limit lets the waiters through on the next release.
	_ = st.SetSetting(ctx, "patch_per_node", "3")
	r.release(ctx, "pve1", false)
	if got := drain(r); len(got) != 2 || got[0] != 3 || got[1] != 5 {
		t.Fatalf("requeued %v, want [3 5]", got)
	}
	if len(r.Waiting()) != 0 {
		t.Fatalf("still waiting: %v", r.Waiting())
	}
}

func TestNodeApplyIsExclusive(t *testing.T) {
	ctx := context.Background()
	r, st, _ := setsEnv(t)
	_ = st.SetSetting(ctx, "patch_per_node", "4")

	r.acquire(ctx, queued(1), "pve1", false)
	if r.acquire(ctx, queued(2), "pve1", true) {
		t.Fatal("node apply ran beside a guest apply")
	}
	// Guests behind the waiting node apply wait too, so it is not starved.
	if r.acquire(ctx, queued(3), "pve1", false) {
		t.Fatal("guest jumped a waiting node apply")
	}
	r.release(ctx, "pve1", false)
	if got := drain(r); len(got) != 1 || got[0] != 2 {
		t.Fatalf("requeued %v, want [2]", got)
	}
	r.acquire(ctx, queued(2), "pve1", true)
	r.release(ctx, "pve1", true)
	if got := drain(r); len(got) != 1 || got[0] != 3 {
		t.Fatalf("requeued %v, want [3]", got)
	}
}

// A job cancelled while it waited does not hold its slot.
func TestCancelledWaiterDoesNotWedge(t *testing.T) {
	ctx := context.Background()
	r, _, _ := setsEnv(t)

	r.acquire(ctx, queued(1), "pve1", false)
	r.acquire(ctx, queued(2), "pve1", false)
	r.acquire(ctx, queued(3), "pve1", false)
	r.release(ctx, "pve1", false) // reserves job 2's slot
	drain(r)

	// Job 2 was cancelled meanwhile: acquire hands back the reserved slot,
	// ClaimJob fails in run, and its deferred release passes the slot on.
	if !r.acquire(ctx, &store.Job{ID: 2, Status: "cancelled"}, "pve1", false) {
		t.Fatal("reserved slot of a cancelled job not returned")
	}
	r.release(ctx, "pve1", false)
	if got := drain(r); len(got) != 1 || got[0] != 3 {
		t.Fatalf("requeued %v, want [3]", got)
	}

	// A cancelled job that was never reserved is neither run nor parked.
	if r.acquire(ctx, &store.Job{ID: 9, Status: "cancelled"}, "pve1", false) {
		t.Fatal("cancelled job ran")
	}
	if _, ok := r.Waiting()[9]; ok {
		t.Fatal("cancelled job parked")
	}
}
