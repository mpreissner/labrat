package patch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/collect"
	"github.com/mpreissner/labrat/internal/pve"
	"github.com/mpreissner/labrat/internal/remote"
	"github.com/mpreissner/labrat/internal/store"
)

// After the guest agent restarts mid-upgrade, labrat waits for the package
// manager (retrying while the agent is still down), then re-runs the upgrade
// and uses that run's result.
func TestRecoverApply(t *testing.T) {
	oldWait, oldRetry := agentWait, agentRetry
	agentWait, agentRetry = time.Minute, 10*time.Millisecond
	t.Cleanup(func() { agentWait, agentRetry = oldWait, oldRetry })

	var mu sync.Mutex
	var scripts []string
	refused := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent/exec"):
			if !refused { // the restarting agent refuses the first command
				refused = true
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"data":null,"message":"QEMU guest agent is not running"}`))
				return
			}
			var body struct {
				Input string `json:"input-data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			scripts = append(scripts, body.Input)
			_, _ = w.Write([]byte(`{"data":{"pid":1}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
			_, _ = w.Write([]byte(`{"data":{"exited":1,"exitcode":0,"out-data":"labrat: apply finished"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pc, err := pve.New(ts.URL, "u@pve!t", "s", false, "")
	if err != nil {
		t.Fatal(err)
	}
	rr, err := remote.NewRunner(pc, "root", filepath.Join(dir, "id"), "", st)
	if err != nil {
		t.Fatal(err)
	}
	r := New(st, pc, rr, nil)

	script, err := collect.ApplyScript(false, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.recoverApply(context.Background(), 1, remote.Target{Kind: "qemu", Node: "pve1", VMID: 243}, script)
	if err != nil || res.Exit != 0 || !strings.Contains(res.Stdout, "apply finished") {
		t.Fatalf("recoverApply = %+v, %v", res, err)
	}
	if len(scripts) != 2 || !strings.Contains(scripts[0], "labrat wait") || !strings.Contains(scripts[1], "labrat apply") {
		t.Fatalf("scripts run: %d, want the wait script then the apply script", len(scripts))
	}
}
