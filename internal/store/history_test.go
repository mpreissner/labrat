package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestHistoryCarriesForward(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if got := st.Setting(ctx, SettingScoringChanged); got != "none" {
		t.Errorf("fresh install scoring_changed = %q, want none", got)
	}
	put := func(d HostDay) string {
		t.Helper()
		prev, err := st.UpsertHostDay(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		return prev
	}
	if p := put(HostDay{HostID: "lxc/a", Day: "2026-12-01", Score: 4, Band: "high", KEV: 0, OSFixable: 10}); p != "" {
		t.Errorf("first prev %q", p)
	}
	// the day's last write wins, and reports the earlier band
	if p := put(HostDay{HostID: "lxc/a", Day: "2026-12-01", Score: 3, Band: "high", OSFixable: 8}); p != "high" {
		t.Errorf("same-day prev %q", p)
	}
	if p := put(HostDay{HostID: "lxc/a", Day: "2026-12-04", Score: 1, Band: "medium", OSFixable: 2}); p != "high" {
		t.Errorf("later prev %q", p)
	}
	put(HostDay{HostID: "vm/b", Day: "2026-12-02", Score: 6, Band: "critical", KEV: 1, Updates: 5})

	days, err := st.History(ctx, []string{"lxc/a", "vm/b"}, "2026-12-01", "2026-12-05")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		day          string
		score        float64
		fixable, kev int
		hosts        int
	}{
		{"2026-12-01", 3, 8, 0, 1},
		{"2026-12-02", 9, 8, 1, 2},
		{"2026-12-03", 9, 8, 1, 2}, // nobody scanned: both carry forward
		{"2026-12-04", 7, 2, 1, 2},
		{"2026-12-05", 7, 2, 1, 2},
	}
	if len(days) != len(want) {
		t.Fatalf("days %+v", days)
	}
	for i, w := range want {
		d := days[i]
		if d.Day != w.day || d.Score != w.score || d.OSFixable != w.fixable || d.KEV != w.kev || d.Hosts != w.hosts || d.Band != "" {
			t.Errorf("day %d = %+v, want %+v", i, d, w)
		}
	}
	// a row before the range is carried in
	one, err := st.History(ctx, []string{"lxc/a"}, "2026-12-03", "2026-12-03")
	if err != nil || len(one) != 1 || one[0].Score != 3 || one[0].Band != "high" || one[0].HostID != "lxc/a" {
		t.Errorf("carried in: %+v %v", one, err)
	}
	if raw, _ := st.HostDays(ctx, "lxc/a", "2026-11-01"); len(raw) != 2 {
		t.Errorf("raw rows %+v", raw)
	}
}

func TestHistoryPrunes(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	old := Day(time.Now().AddDate(0, 0, -HistoryDays-5))
	if _, err := st.UpsertHostDay(ctx, HostDay{HostID: "lxc/a", Day: old, Band: "none"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertHostDay(ctx, HostDay{HostID: "lxc/a", Day: Day(time.Now()), Band: "none"}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := st.HostDays(ctx, "lxc/a", "2000-01-01"); len(raw) != 1 {
		t.Errorf("rows past %d days kept: %+v", HistoryDays, raw)
	}
}

func TestBackfillHostDaily(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if err := st.SyncHosts(ctx, []Host{{ID: "lxc/a", Name: "a", Kind: "lxc", Node: "n1", Status: "running"}}); err != nil {
		t.Fatal(err)
	}
	for _, v := range []float64{5, 2} {
		id, err := st.StartScan(ctx, "lxc/a")
		if err != nil {
			t.Fatal(err)
		}
		if err := st.FinishScan(ctx, &ScanResult{Scan: Scan{ID: id, HostID: "lxc/a", Status: "ok"},
			Updates: []Update{{Name: "curl", Action: "upgrade"}}}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.db.ExecContext(ctx, `UPDATE scans SET exposure_value=?, exposure_band='high' WHERE id=?`, v, id); err != nil {
			t.Fatal(err)
		}
	}
	// an upgrade from a version without history: no rows, scans present
	if _, err := st.db.ExecContext(ctx, `DELETE FROM host_daily; DELETE FROM settings WHERE key=?`, SettingScoringChanged); err != nil {
		t.Fatal(err)
	}
	if err := st.backfillHostDaily(ctx); err != nil {
		t.Fatal(err)
	}
	if got := st.Setting(ctx, SettingScoringChanged); got != Day(time.Now()) {
		t.Errorf("scoring_changed = %q after upgrade", got)
	}
	raw, err := st.HostDays(ctx, "lxc/a", "2000-01-01")
	if err != nil || len(raw) != 1 || raw[0].Score != 2 || raw[0].Updates != 1 {
		t.Errorf("backfill rows %+v %v (want the day's last scan)", raw, err)
	}
}

func TestOSVCache(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	k1, k2 := OSVKey{"curl", "8.14.1-1"}, OSVKey{"zlib", "1.3"}
	if err := st.PutOSVCache(ctx, "Debian:13", map[OSVKey][]string{k1: {"CVE-1", "CVE-2"}, k2: nil}); err != nil {
		t.Fatal(err)
	}
	got, err := st.OSVCached(ctx, "Debian:13", []OSVKey{k1, k2, {"bash", "5"}}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[k1]) != 2 || got[k2] == nil && len(got[k2]) != 0 {
		t.Errorf("cached %+v", got)
	}
	if _, ok := got[k2]; !ok {
		t.Error("a package with no vulns must be cached too")
	}
	if got, _ := st.OSVCached(ctx, "Debian:12", []OSVKey{k1}, time.Hour); len(got) != 0 {
		t.Errorf("other ecosystem %+v", got)
	}
	if got, _ := st.OSVCached(ctx, "Debian:13", []OSVKey{k1}, -time.Second); len(got) != 0 {
		t.Errorf("stale entry returned %+v", got)
	}
}

func TestSecurityPending(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	now := time.Now()
	day := func(ago int) string { return Day(now.AddDate(0, 0, -ago)) }
	for _, d := range []HostDay{
		{HostID: "lxc/a", Day: day(5), Security: 2},
		{HostID: "lxc/a", Day: day(4), Security: 0},
		{HostID: "lxc/a", Day: day(3), Security: 1},
		{HostID: "lxc/a", Day: day(1), Security: 3},
		{HostID: "vm/b", Day: day(2), Security: 4},
		{HostID: "vm/b", Day: day(1), Security: 0},
	} {
		if _, err := st.UpsertHostDay(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.SecurityPending(ctx, []string{"lxc/a", "vm/b", "vm/none"})
	if err != nil {
		t.Fatal(err)
	}
	if a := got["lxc/a"]; a.Count != 3 || a.Since != day(3) {
		t.Errorf("a = %+v, want 3 since %s", a, day(3))
	}
	if b := got["vm/b"]; b.Count != 0 || b.Since != "" {
		t.Errorf("b = %+v", b)
	}
	if _, ok := got["vm/none"]; ok || len(got) != 2 {
		t.Errorf("got %+v", got)
	}
}

// Rows written before fix_score existed read as -1, not as nothing fixable,
// and a day with any such host sums to -1.
func TestHistoryFixScoreUnknown(t *testing.T) {
	ctx := context.Background()
	st := openTest(t)
	if _, err := st.db.ExecContext(ctx, `INSERT INTO host_daily(host_id,day,scan_id,score,band,os_fixable,os_open,ctr_fixable,ctr_open,kev,updates,security,reboot,failed,os_score,ctr_score)
		VALUES('lxc/old','2026-12-01',1,2,'high',0,0,0,0,0,0,0,0,0,2,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertHostDay(ctx, HostDay{HostID: "vm/new", Day: "2026-12-01", Score: 1, Band: "medium", FixScore: 0.5, FixKEV: 1}); err != nil {
		t.Fatal(err)
	}
	one, err := st.History(ctx, []string{"vm/new"}, "2026-12-01", "2026-12-01")
	if err != nil || len(one) != 1 || one[0].FixScore != 0.5 || one[0].FixKEV != 1 {
		t.Fatalf("new host: %+v %v", one, err)
	}
	old, err := st.History(ctx, []string{"lxc/old"}, "2026-12-01", "2026-12-01")
	if err != nil || len(old) != 1 || old[0].FixScore != -1 {
		t.Fatalf("old row: %+v %v", old, err)
	}
	both, err := st.History(ctx, []string{"lxc/old", "vm/new"}, "2026-12-01", "2026-12-01")
	if err != nil || len(both) != 1 || both[0].FixScore != -1 {
		t.Fatalf("mixed day: %+v %v", both, err)
	}
	if _, err := st.UpsertHostDay(ctx, HostDay{HostID: "lxc/old", Day: "2026-12-02", Score: 2, Band: "high"}); err != nil {
		t.Fatal(err)
	}
	both, _ = st.History(ctx, []string{"lxc/old", "vm/new"}, "2026-12-02", "2026-12-02")
	if len(both) != 1 || both[0].FixScore != 0.5 {
		t.Errorf("after rescan: %+v", both)
	}
}
