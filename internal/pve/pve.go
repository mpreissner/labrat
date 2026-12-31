// Package pve is a minimal Proxmox VE API client covering what labrat needs:
// inventory, guest agent exec, snapshots, power and task tracking.
package pve

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type Client struct {
	base string
	auth string
	http *http.Client
}

// New builds a client. baseURL is like https://pve.lan:8006.
func New(baseURL, tokenID, secret string, insecure bool, caFile string) (*Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if insecure {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // opt-in for self-signed lab clusters
	} else if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read PVE CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("PVE CA file contains no certificates")
		}
		tlsCfg.RootCAs = pool
	}
	base := strings.TrimRight(baseURL, "/")
	base = strings.TrimSuffix(base, "/api2/json")
	return &Client{
		base: base + "/api2/json",
		auth: "PVEAPIToken=" + tokenID + "=" + secret,
		http: &http.Client{
			Timeout:   90 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment},
		},
	}, nil
}

// APIError carries a non-2xx response.
type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string { return fmt.Sprintf("pve api: %d %s", e.Status, e.Body) }

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(raw))
		if msg == "" {
			msg = resp.Status
		}
		return &APIError{Status: resp.StatusCode, Body: msg}
	}
	if out == nil {
		return nil
	}
	env := struct {
		Data json.RawMessage `json:"data"`
	}{}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

// ---- inventory ----

type Resource struct {
	ID       string `json:"id"` // qemu/101
	Type     string `json:"type"`
	VMID     int    `json:"vmid"`
	Node     string `json:"node"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Tags     string `json:"tags"`
	Template int    `json:"template"`
}

func (c *Client) Guests(ctx context.Context) ([]Resource, error) {
	var rs []Resource
	if err := c.do(ctx, http.MethodGet, "/cluster/resources?type=vm", nil, &rs); err != nil {
		return nil, err
	}
	out := rs[:0]
	for _, r := range rs {
		if r.Template == 1 || (r.Type != "qemu" && r.Type != "lxc") {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

type NodeStatus struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Online int    `json:"online"`
	Local  int    `json:"local"`
}

// Nodes returns cluster members (works on standalone nodes too).
func (c *Client) Nodes(ctx context.Context) ([]NodeStatus, error) {
	var st []NodeStatus
	if err := c.do(ctx, http.MethodGet, "/cluster/status", nil, &st); err != nil {
		return nil, err
	}
	var out []NodeStatus
	for _, s := range st {
		if s.Type == "node" {
			out = append(out, s)
		}
	}
	return out, nil
}

func guestPath(kind, node string, vmid int) string {
	return fmt.Sprintf("/nodes/%s/%s/%d", url.PathEscape(node), kind, vmid)
}

// ---- guest agent ----

type OSInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	PrettyName    string `json:"pretty-name"`
	Version       string `json:"version"`
	VersionID     string `json:"version-id"`
	KernelRelease string `json:"kernel-release"`
}

func (c *Client) AgentOSInfo(ctx context.Context, node string, vmid int) (*OSInfo, error) {
	var out struct {
		Result OSInfo `json:"result"`
	}
	if err := c.do(ctx, http.MethodGet, guestPath("qemu", node, vmid)+"/agent/get-osinfo", nil, &out); err != nil {
		return nil, err
	}
	return &out.Result, nil
}

func (c *Client) AgentPing(ctx context.Context, node string, vmid int) error {
	return c.do(ctx, http.MethodPost, guestPath("qemu", node, vmid)+"/agent/ping", map[string]any{}, nil)
}

type ExecStatus struct {
	Exited       int    `json:"exited"`
	ExitCode     int    `json:"exitcode"`
	OutData      string `json:"out-data"`
	ErrData      string `json:"err-data"`
	OutTruncated int    `json:"out-truncated"`
	Signal       int    `json:"signal"`
}

// ErrExecLost means the guest agent no longer knows a command it started,
// almost always because the agent restarted (for example when the package
// upgrade it was running upgraded qemu-guest-agent itself). The command may
// still be running or may have finished; its output and exit status are lost.
var ErrExecLost = errors.New("guest agent lost track of the command (the agent restarted)")

// agentOutage is how long AgentExec keeps polling through errors that mean
// the agent is briefly unreachable, such as while it restarts.
var agentOutage = 3 * time.Minute

// AgentUnavailable reports whether err means the guest agent cannot answer
// right now (it is not running, or is restarting), as opposed to a real
// failure of the request.
func AgentUnavailable(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusInternalServerError {
		return false
	}
	b := strings.ToLower(ae.Body)
	return strings.Contains(b, "not running") || strings.Contains(b, "got timeout") || strings.Contains(b, "unable to connect")
}

// AgentExec runs a command through the QEMU guest agent and waits for it.
func (c *Client) AgentExec(ctx context.Context, node string, vmid int, argv []string, stdin string) (*ExecStatus, error) {
	body := map[string]any{"command": argv}
	if stdin != "" {
		body["input-data"] = stdin
	}
	var started struct {
		PID int `json:"pid"`
	}
	p := guestPath("qemu", node, vmid)
	if err := c.do(ctx, http.MethodPost, p+"/agent/exec", body, &started); err != nil {
		return nil, err
	}
	delay := 500 * time.Millisecond
	var downSince time.Time
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		var st ExecStatus
		if err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/agent/exec-status?pid=%d", p, started.PID), nil, &st); err != nil {
			var ae *APIError
			switch {
			case errors.As(err, &ae) && strings.Contains(ae.Body, "does not exist"):
				return nil, fmt.Errorf("%w: %v", ErrExecLost, err)
			case AgentUnavailable(err):
				if downSince.IsZero() {
					downSince = time.Now()
				}
				if time.Since(downSince) < agentOutage {
					continue
				}
			}
			return nil, err
		}
		downSince = time.Time{}
		if st.Exited == 1 {
			return &st, nil
		}
		if delay < 5*time.Second {
			delay += 500 * time.Millisecond
		}
	}
}

// ---- snapshots ----

type Snapshot struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	SnapTime    int64  `json:"snaptime"`
	Parent      string `json:"parent"`
}

func (c *Client) Snapshots(ctx context.Context, kind, node string, vmid int) ([]Snapshot, error) {
	var out []Snapshot
	if err := c.do(ctx, http.MethodGet, guestPath(kind, node, vmid)+"/snapshot", nil, &out); err != nil {
		return nil, err
	}
	res := out[:0]
	for _, s := range out {
		if s.Name != "current" {
			res = append(res, s)
		}
	}
	return res, nil
}

func (c *Client) CreateSnapshot(ctx context.Context, kind, node string, vmid int, name, desc string) error {
	var upid string
	if err := c.do(ctx, http.MethodPost, guestPath(kind, node, vmid)+"/snapshot", map[string]any{"snapname": name, "description": desc}, &upid); err != nil {
		return err
	}
	return c.WaitTask(ctx, node, upid)
}

func (c *Client) DeleteSnapshot(ctx context.Context, kind, node string, vmid int, name string) error {
	var upid string
	if err := c.do(ctx, http.MethodDelete, guestPath(kind, node, vmid)+"/snapshot/"+url.PathEscape(name), nil, &upid); err != nil {
		return err
	}
	return c.WaitTask(ctx, node, upid)
}

// RollbackSnapshot rolls a guest back and starts it again.
func (c *Client) RollbackSnapshot(ctx context.Context, kind, node string, vmid int, name string) error {
	p := guestPath(kind, node, vmid) + "/snapshot/" + url.PathEscape(name) + "/rollback"
	var upid string
	err := c.do(ctx, http.MethodPost, p, map[string]any{"start": 1}, &upid)
	var apiErr *APIError
	if errors.As(err, &apiErr) && strings.Contains(apiErr.Body, "start") {
		// Older PVE without the start parameter.
		if err = c.do(ctx, http.MethodPost, p, map[string]any{}, &upid); err != nil {
			return err
		}
		if err = c.WaitTask(ctx, node, upid); err != nil {
			return err
		}
		return c.Power(ctx, kind, node, vmid, "start")
	}
	if err != nil {
		return err
	}
	return c.WaitTask(ctx, node, upid)
}

// ---- power ----

type GuestStatus struct {
	Status string `json:"status"`
	Uptime int64  `json:"uptime"`
}

func (c *Client) Status(ctx context.Context, kind, node string, vmid int) (*GuestStatus, error) {
	var st GuestStatus
	err := c.do(ctx, http.MethodGet, guestPath(kind, node, vmid)+"/status/current", nil, &st)
	return &st, err
}

// Power runs a status action: start, reboot, shutdown.
func (c *Client) Power(ctx context.Context, kind, node string, vmid int, action string) error {
	var upid string
	if err := c.do(ctx, http.MethodPost, guestPath(kind, node, vmid)+"/status/"+action, map[string]any{}, &upid); err != nil {
		return err
	}
	return c.WaitTask(ctx, node, upid)
}

// ---- tasks ----

// WaitTask polls a UPID until it stops and returns an error unless it ended OK.
func (c *Client) WaitTask(ctx context.Context, node, upid string) error {
	if upid == "" {
		return nil
	}
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := c.do(ctx, http.MethodGet, "/nodes/"+url.PathEscape(node)+"/tasks/"+url.PathEscape(upid)+"/status", nil, &st); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus != "OK" && !strings.HasPrefix(st.ExitStatus, "WARNINGS") {
				return fmt.Errorf("task failed: %s", st.ExitStatus)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// Version checks connectivity and returns the PVE version string.
func (c *Client) Version(ctx context.Context) (string, error) {
	var v struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	err := c.do(ctx, http.MethodGet, "/version", nil, &v)
	return v.Version, err
}
