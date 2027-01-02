// Package remote runs scripts on hosts without agents: QEMU guests through the
// Proxmox guest agent, LXC containers via SSH to the owning node + pct exec,
// and the PVE nodes themselves via SSH.
package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/mpreissner/labrat/internal/pve"
)

// Target identifies where a script runs.
type Target struct {
	Kind    string // qemu | lxc | node
	Node    string
	VMID    int
	Windows bool
}

// Result of a remote command.
type Result struct {
	Stdout string
	Stderr string
	Exit   int
}

// HostKeyStore persists trust-on-first-use SSH host keys.
type HostKeyStore interface {
	KnownHost(ctx context.Context, addr string) (string, bool)
	AddKnownHost(ctx context.Context, addr, key string) error
}

// Runner dispatches scripts to the right transport.
type Runner struct {
	PVE       *pve.Client
	SSHUser   string
	signer    ssh.Signer
	pubKey    string
	hostKeyCB ssh.HostKeyCallback
	keys      HostKeyStore

	mu        sync.Mutex
	nodeAddrs map[string]string
}

// NewRunner loads (or generates) the SSH key and configures host key checking.
func NewRunner(client *pve.Client, sshUser, keyFile, knownHostsFile string, keys HostKeyStore) (*Runner, error) {
	signer, pub, err := loadOrCreateKey(keyFile)
	if err != nil {
		return nil, err
	}
	r := &Runner{PVE: client, SSHUser: sshUser, signer: signer, pubKey: pub, keys: keys, nodeAddrs: map[string]string{}}
	if knownHostsFile != "" {
		cb, err := knownhosts.New(knownHostsFile)
		if err != nil {
			return nil, fmt.Errorf("known hosts: %w", err)
		}
		r.hostKeyCB = cb
	}
	return r, nil
}

// PublicKey returns the authorized_keys line to install on PVE nodes.
func (r *Runner) PublicKey() string { return r.pubKey }

// SetNodeAddrs records node name -> address from /cluster/status.
func (r *Runner) SetNodeAddrs(m map[string]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, v := range m {
		r.nodeAddrs[k] = v
	}
}

func (r *Runner) nodeAddr(node string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a := r.nodeAddrs[node]; a != "" {
		return a
	}
	return node // fall back to DNS
}

// Run executes script on target. The script is delivered on stdin (or encoded
// for PowerShell) so no shell quoting of its contents is needed.
func (r *Runner) Run(ctx context.Context, t Target, script string) (*Result, error) {
	return r.RunStream(ctx, t, script, nil)
}

// RunStream is Run that also hands each line of standard output to line, if
// it is not nil. Over SSH (nodes and LXCs) the lines come as the command
// prints them; the guest agent returns a VM's output only when the command
// ends, so there they all come then. Result.Stdout still holds the output.
// line may be called from another goroutine, and never after RunStream returns.
func (r *Runner) RunStream(ctx context.Context, t Target, script string, line func(string)) (*Result, error) {
	switch t.Kind {
	case "qemu":
		if r.PVE == nil {
			return nil, errors.New("proxmox not configured")
		}
		var argv []string
		stdin := ""
		if t.Windows {
			argv = []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", EncodePowerShell(script)}
		} else {
			argv = []string{"/bin/sh", "-s"}
			stdin = script
		}
		st, err := r.PVE.AgentExec(ctx, t.Node, t.VMID, argv, stdin)
		if err != nil {
			return nil, fmt.Errorf("guest agent: %w", err)
		}
		res := &Result{Stdout: st.OutData, Stderr: st.ErrData, Exit: st.ExitCode}
		if st.OutTruncated == 1 {
			res.Stderr += "\n[labrat] guest agent output truncated"
		}
		if line != nil {
			w := &lineWriter{fn: line}
			_, _ = w.Write([]byte(res.Stdout))
			w.flush()
		}
		return res, nil
	case "lxc":
		return r.ssh(ctx, t.Node, "pct exec "+strconv.Itoa(t.VMID)+" -- /bin/sh -s", script, line)
	case "node":
		return r.ssh(ctx, t.Node, "/bin/sh -s", script, line)
	}
	return nil, fmt.Errorf("unknown target kind %q", t.Kind)
}

func (r *Runner) ssh(ctx context.Context, node, cmd, stdin string, line func(string)) (*Result, error) {
	addr := r.nodeAddr(node)
	hostPort := net.JoinHostPort(addr, "22")
	cfg := &ssh.ClientConfig{
		User:            r.SSHUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(r.signer)},
		HostKeyCallback: r.callback(ctx),
		Timeout:         15 * time.Second,
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", hostPort)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", node, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, hostPort, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh %s: %w", node, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	var out, errb bytes.Buffer
	var lw *lineWriter
	if line != nil {
		lw = &lineWriter{fn: line}
		sess.Stdout = io.MultiWriter(&limitedBuffer{buf: &out, max: 64 << 20}, lw)
	} else {
		sess.Stdout = &limitedBuffer{buf: &out, max: 64 << 20}
	}
	sess.Stderr = &limitedBuffer{buf: &errb, max: 4 << 20}
	sess.Stdin = strings.NewReader(stdin)

	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		client.Close()
		if lw != nil {
			lw.stop()
		}
		return nil, ctx.Err()
	case err = <-done:
	}
	if lw != nil {
		lw.flush()
	}
	res := &Result{Stdout: out.String(), Stderr: errb.String()}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		res.Exit = exitErr.ExitStatus()
		return res, nil
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (r *Runner) callback(ctx context.Context) ssh.HostKeyCallback {
	if r.hostKeyCB != nil {
		return r.hostKeyCB
	}
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		got := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
		if r.keys == nil {
			return errors.New("no host key store configured")
		}
		if want, ok := r.keys.KnownHost(ctx, hostname); ok {
			if want != got {
				return fmt.Errorf("host key for %s changed (expected %s); remove it under Settings if this is intentional", hostname, ssh.FingerprintSHA256(key))
			}
			return nil
		}
		return r.keys.AddKnownHost(ctx, hostname, got)
	}
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// lineWriter calls fn for each complete line written to it. A carriage
// return starts the line over, as on a terminal, so a progress counter
// yields its last state. flush hands on a last line with no newline; after
// stop nothing more is handed on.
type lineWriter struct {
	mu      sync.Mutex
	fn      func(string)
	partial []byte
	cr      bool // the last byte was a carriage return
	stopped bool
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return len(p), nil
	}
	for _, b := range p {
		if w.cr && b != '\n' {
			w.partial = w.partial[:0]
		}
		w.cr = b == '\r'
		switch b {
		case '\n':
			w.emit()
		case '\r':
		default:
			if len(w.partial) < 64<<10 {
				w.partial = append(w.partial, b)
			}
		}
	}
	return len(p), nil
}

// emit hands on the pending line; the caller holds mu.
func (w *lineWriter) emit() {
	l := string(w.partial)
	w.partial = w.partial[:0]
	w.fn(l)
}

func (w *lineWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.stopped && len(w.partial) > 0 {
		w.emit()
	}
	w.stopped = true
}

func (w *lineWriter) stop() {
	w.mu.Lock()
	w.stopped = true
	w.mu.Unlock()
}

// EncodePowerShell encodes a script for -EncodedCommand (base64 UTF-16LE).
func EncodePowerShell(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func loadOrCreateKey(path string) (ssh.Signer, string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, "", gerr
		}
		block, merr := ssh.MarshalPrivateKey(priv, "labrat")
		if merr != nil {
			return nil, "", merr
		}
		raw = pem.EncodeToMemory(block)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, "", err
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return nil, "", err
		}
	} else if err != nil {
		return nil, "", fmt.Errorf("read ssh key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, "", fmt.Errorf("parse ssh key %s: %w", path, err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " labrat"
	_ = os.WriteFile(path+".pub", []byte(pub+"\n"), 0o644)
	return signer, pub, nil
}
