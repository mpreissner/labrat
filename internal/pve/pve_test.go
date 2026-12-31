package pve

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// agentServer answers guest-exec with pid 7 and each exec-status poll with
// the next of statuses (code and body), repeating the last.
func agentServer(t *testing.T, statuses ...[2]string) *Client {
	var n atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent/exec"):
			_, _ = w.Write([]byte(`{"data":{"pid":7}}`))
		case strings.HasSuffix(r.URL.Path, "/agent/exec-status"):
			i := int(n.Add(1)) - 1
			if i >= len(statuses) {
				i = len(statuses) - 1
			}
			if statuses[i][0] != "200" {
				w.WriteHeader(http.StatusInternalServerError)
			}
			_, _ = w.Write([]byte(statuses[i][1]))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	c, err := New(ts.URL, "u@pve!t", "s", false, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const (
	notRunning = `{"data":null,"message":"QEMU guest agent is not running\n"}`
	pidGone    = `{"data":null,"message":"Agent error: PID ld does not exist\n"}`
	exited     = `{"data":{"exited":1,"exitcode":0,"out-data":"done"}}`
)

func TestAgentExecRidesOutRestart(t *testing.T) {
	c := agentServer(t, [2]string{"500", notRunning}, [2]string{"200", exited})
	st, err := c.AgentExec(context.Background(), "pve1", 101, []string{"true"}, "")
	if err != nil || st.OutData != "done" {
		t.Fatalf("AgentExec = %+v, %v; want done", st, err)
	}
}

func TestAgentExecLost(t *testing.T) {
	c := agentServer(t, [2]string{"500", notRunning}, [2]string{"500", pidGone})
	_, err := c.AgentExec(context.Background(), "pve1", 101, []string{"true"}, "")
	if !errors.Is(err, ErrExecLost) {
		t.Fatalf("err = %v, want ErrExecLost", err)
	}
}

func TestAgentExecOutageLimit(t *testing.T) {
	old := agentOutage
	agentOutage = 0
	t.Cleanup(func() { agentOutage = old })
	c := agentServer(t, [2]string{"500", notRunning})
	_, err := c.AgentExec(context.Background(), "pve1", 101, []string{"true"}, "")
	if !AgentUnavailable(err) || errors.Is(err, ErrExecLost) {
		t.Fatalf("err = %v, want the agent-unavailable error", err)
	}
}
