package patch

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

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
