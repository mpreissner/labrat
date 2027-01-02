package patch

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mpreissner/labrat/internal/store"
)

func TestStreamer(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.SyncHosts(ctx, []store.Host{{ID: "node/pve1", Kind: "node", Node: "pve1", Name: "pve1", Status: "online"}}); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateJob(ctx, "node/pve1", "apply", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Store: st}
	s := r.newStreamer(ctx, id, func(l string) bool { return !strings.HasPrefix(l, "@@") })
	s.line("Unpacking foo")
	// Logged as it arrives, before the command ends.
	if logs, _ := st.Logs(ctx, id); len(logs) != 1 || logs[0].Line != "| Unpacking foo" {
		t.Fatalf("streamed: %+v", logs)
	}
	s.line("@@SECTION x")
	s.line("   ")
	for i := 0; i < streamHead+streamTail+5; i++ {
		s.line(fmt.Sprintf("line %d", i))
	}
	s.finish()
	s.line("after finish")
	logs, _ := st.Logs(ctx, id)
	if len(logs) != streamHead+1+streamTail {
		t.Fatalf("got %d lines", len(logs))
	}
	if l := logs[streamHead].Line; l != "… 6 lines omitted" {
		t.Fatalf("omitted line: %q", l)
	}
	if l := logs[len(logs)-1].Line; l != fmt.Sprintf("| line %d", streamHead+streamTail+4) {
		t.Fatalf("last line: %q", l)
	}
}
