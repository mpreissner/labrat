package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateEvalsAndFingerprints(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	k1 := EvalKey{Distro: "Debian:13", Unit: "openssl", From: "3.0.1", To: "3.0.2", Action: "upgrade"}
	k2 := EvalKey{Distro: "Debian:13", Unit: "vim", From: "1", To: "2", Action: "upgrade"}
	k3 := EvalKey{Distro: "Alpine:v3.22", Unit: "vim", From: "1", To: "2", Action: "upgrade"}
	if err := st.PutUpdateEvals(ctx, "openai/m", 1, map[EvalKey]UpdateEval{
		k1: {Risk: "medium", Note: "tls", Watch: []string{"restart nginx"}},
		k2: {Risk: "low", Note: "editor"},
		k3: {Risk: "low", Note: "editor"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.UpdateEvals(ctx, "openai/m", 1, []EvalKey{k1, k2, {Distro: "Debian:13", Unit: "curl"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[k1].Watch[0] != "restart nginx" || got[k2].Risk != "low" {
		t.Fatalf("evals: %+v", got)
	}
	if got, _ := st.UpdateEvals(ctx, "openai/other", 1, []EvalKey{k1}); len(got) != 0 {
		t.Fatal("evaluation returned for another model")
	}
	if got, _ := st.UpdateEvals(ctx, "openai/m", 2, []EvalKey{k1}); len(got) != 0 {
		t.Fatal("evaluation returned for another prompt version")
	}
	// k3 was never read; age it past the prune horizon.
	if _, err := st.db.Exec(`UPDATE update_evals SET used_at=? WHERE distro='Alpine:v3.22'`, time.Now().Add(-100*24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PruneUpdateEvals(ctx, 90*24*time.Hour); err != nil || n != 1 {
		t.Fatalf("pruned %d, err %v; want 1", n, err)
	}
	if n := st.CountUpdateEvals(ctx); n != 2 {
		t.Fatalf("count=%d", n)
	}

	if err := st.SyncHosts(ctx, []Host{{ID: "lxc/1", Kind: "lxc", Node: "n", VMID: 1, Name: "a"}}); err != nil {
		t.Fatal(err)
	}
	s1, _ := st.StartScan(ctx, "lxc/1")
	_ = st.FinishScan(ctx, &ScanResult{Scan: Scan{ID: s1, HostID: "lxc/1", Status: "ok"}})
	s2, _ := st.StartScan(ctx, "lxc/1")
	_ = st.FinishScan(ctx, &ScanResult{Scan: Scan{ID: s2, HostID: "lxc/1", Status: "ok"}})
	_ = st.SetReviewFingerprint(ctx, s1, "fp")
	if _, err := st.ReviewByFingerprint(ctx, "fp", time.Hour, s2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("match without a stored review: %v", err)
	}
	_ = st.SetLLMReview(ctx, s1, `{"risk":"low"}`)
	m, err := st.ReviewByFingerprint(ctx, "fp", time.Hour, s2)
	if err != nil || m.ScanID != s1 || m.HostName != "a" {
		t.Fatalf("match %+v, err %v", m, err)
	}
	if _, err := st.ReviewByFingerprint(ctx, "fp", time.Hour, s1); !errors.Is(err, ErrNotFound) {
		t.Fatal("excluded scan matched")
	}
	if err := st.ClearUpdateEvals(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReviewByFingerprint(ctx, "fp", time.Hour, s2); !errors.Is(err, ErrNotFound) || st.CountUpdateEvals(ctx) != 0 {
		t.Fatal("clear left evaluations or fingerprints behind")
	}
}
