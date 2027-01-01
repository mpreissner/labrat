package patch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

// settleRunner returns a Runner whose guest answers the nth failed-services
// check with outputs[n] (the last output repeats), and a count of checks.
func settleRunner(t *testing.T, grace time.Duration, outputs ...string) (*Runner, func() int) {
	t.Helper()
	oldL, oldW, oldP := settleLinux, settleWindows, settlePoll
	settleLinux, settleWindows, settlePoll = grace, grace, 10*time.Millisecond
	t.Cleanup(func() { settleLinux, settleWindows, settlePoll = oldL, oldW, oldP })

	var mu sync.Mutex
	execs := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent/exec"):
			execs++
			_, _ = w.Write([]byte(`{"data":{"pid":1}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
			out := outputs[min(execs, len(outputs))-1]
			out = strings.ReplaceAll(out, "\n", `\n`)
			_, _ = w.Write([]byte(`{"data":{"exited":1,"exitcode":0,"out-data":"` + out + `"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	pc, err := pve.New(ts.URL, "u@pve!t", "s", false, "")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := remote.NewRunner(pc, "root", filepath.Join(dir, "id"), "", st)
	if err != nil {
		t.Fatal(err)
	}
	return New(st, pc, rr, nil), func() int { mu.Lock(); defer mu.Unlock(); return execs }
}

// Services that are still starting after a reboot are waited for, and the
// wait ends as soon as only the services failing before the patch remain.
func TestSettleWaitsForServices(t *testing.T) {
	r, checks := settleRunner(t, time.Minute, "CDPSvc\nW32Time\nedgeupdate\n", "W32Time\nedgeupdate\n", "edgeupdate\n")
	tgt := remote.Target{Kind: "qemu", Node: "pve1", VMID: 134, Windows: true}
	r.settle(context.Background(), 1, tgt, []string{"edgeupdate"})
	if n := checks(); n != 3 {
		t.Fatalf("checks = %d, want 3", n)
	}
}

// A service that never starts ends the wait at the grace period.
func TestSettleGivesUp(t *testing.T) {
	r, checks := settleRunner(t, 2*time.Second, "nginx.service\n")
	start := time.Now()
	r.settle(context.Background(), 1, remote.Target{Kind: "qemu", Node: "pve1", VMID: 101}, nil)
	if d := time.Since(start); d < settleLinux || d > 10*time.Second {
		t.Fatalf("settle took %s, want about %s", d, settleLinux)
	}
	if checks() < 2 {
		t.Fatalf("checks = %d, want several", checks())
	}
}

func TestNewlyFailed(t *testing.T) {
	got := newlyFailed([]string{"a", "b"}, []string{"b", "c", "d"})
	if strings.Join(got, ",") != "c,d" {
		t.Fatalf("newlyFailed = %v", got)
	}
}
