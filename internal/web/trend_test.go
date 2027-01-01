package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/store"
)

func TestSvgSpark(t *testing.T) {
	if got := svgSpark("score", "2026-12-01", []float64{3}, true); got != "" {
		t.Fatalf("one value drew %q", got)
	}
	got := string(svgSpark("score <x>", "2026-12-01", []float64{4, 2.5, 1}, true))
	for _, want := range []string{`aria-label="score &lt;x&gt; 4.0 → 1.0 over 3 days"`, "<polyline", "<circle"} {
		if !strings.Contains(got, want) {
			t.Errorf("spark lacks %q: %s", want, got)
		}
	}
}

func TestDelta(t *testing.T) {
	now := time.Now()
	day := func(back int, fixable int) store.HostDay {
		return store.HostDay{Day: store.Day(now.AddDate(0, 0, -back)), OSFixable: fixable}
	}
	if d, dir := delta([]store.HostDay{day(3, 9), day(0, 4)}, mFixable, false); d != "" || dir != "" {
		t.Fatalf("no row 7 days back: %q %q", d, dir)
	}
	if d, dir := delta([]store.HostDay{day(7, 9), day(0, 4)}, mFixable, false); d != "▼ 5 vs 7 days ago" || dir != "better" {
		t.Fatalf("fewer: %q %q", d, dir)
	}
	if d, dir := delta([]store.HostDay{day(7, 1), day(0, 4)}, mFixable, false); d != "▲ 3 vs 7 days ago" || dir != "worse" {
		t.Fatalf("more: %q %q", d, dir)
	}
	if _, dir := delta([]store.HostDay{day(7, 4), day(0, 4)}, mFixable, false); dir != "same" {
		t.Fatalf("same: %q", dir)
	}
}

func TestInertHiding(t *testing.T) {
	vs := []*store.Vuln{
		{ID: "A", Packages: []string{"linux-libc-dev"}},
		{ID: "B", Packages: []string{"linux-image-6.1.0-9-amd64"}},
		{ID: "C", Packages: []string{"openssl"}},
	}
	markInert(vs, true)
	if n := countInert(vs); n != 2 {
		t.Fatalf("in a container %d inert, want 2", n)
	}
	out, n := hideInert(vs)
	if n != 2 || len(out) != 1 || out[0].ID != "C" || len(vs) != 3 {
		t.Fatalf("hideInert = %d %v (input %d)", n, out, len(vs))
	}
	markInert(vs, false)
	if n := countInert(vs); n != 1 {
		t.Fatalf("on a VM %d inert, want 1 (headers only)", n)
	}
}

func TestHistoryAPI(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	now := time.Now()
	for _, d := range []store.HostDay{
		{HostID: "qemu/101", Day: store.Day(now.AddDate(0, 0, -7)), Score: 3, Band: "high", OSFixable: 9},
		{HostID: "qemu/101", Day: store.Day(now), Score: 1, Band: "medium", OSFixable: 4},
		{HostID: "node/pve1", Day: store.Day(now), Score: 0.2, Band: "critical", KEV: 1},
		{HostID: "lxc/200", Day: store.Day(now), Score: 9, Band: "critical", KEV: 5}, // ignored: out of the rollup
	} {
		if _, err := st.UpsertHostDay(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := get(t, c, ts.URL+"/api/v1/history"); code != http.StatusUnauthorized {
		t.Fatalf("no token = %d, want 401", code)
	}
	tok := "lr_" + RandomToken(16)
	if err := st.SetSetting(ctx, "api_token_hash", hashToken(tok)); err != nil {
		t.Fatal(err)
	}
	fetch := func(path string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	code, out := fetch("/api/v1/hosts/qemu/101/history?days=30")
	if code != 200 || out["host"] != "qemu/101" {
		t.Fatalf("host history: %d %v", code, out)
	}
	days := out["days"].([]any)
	if len(days) != 8 { // the first row carried forward through today
		t.Fatalf("host history has %d days, want 8", len(days))
	}
	if last := days[7].(map[string]any); last["band"] != "medium" || last["os_fixable"].(float64) != 4 {
		t.Fatalf("last day = %v", last)
	}

	code, out = fetch("/api/v1/history?days=3")
	if code != 200 {
		t.Fatalf("rollup: %d", code)
	}
	days = out["days"].([]any)
	last := days[len(days)-1].(map[string]any)
	if last["band"] != "critical" || last["kev"].(float64) != 1 || last["hosts"].(float64) != 2 {
		t.Fatalf("rollup today = %v, want critical, 1 KEV, 2 hosts", last)
	}
	if code, _ := fetch("/api/v1/hosts/qemu/999/history"); code != http.StatusNotFound {
		t.Fatalf("unknown host = %d, want 404", code)
	}
}

func TestScoringBanner(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	if err := st.SetSetting(ctx, store.SettingScoringChanged, "2027-01-01"); err != nil {
		t.Fatal(err)
	}
	post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL)
	if _, body := get(t, c, ts.URL+"/"); !strings.Contains(body, "Since 2027-01-01 labrat checks every installed package") {
		t.Fatal("banner missing")
	}
	resp := post(t, c, ts, "/settings/scoring-banner", url.Values{}, ts.URL)
	if resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound {
		t.Fatalf("dismiss = %d", resp.StatusCode)
	}
	if _, body := get(t, c, ts.URL+"/"); strings.Contains(body, "checks every installed package") {
		t.Fatal("banner still shown after dismiss")
	}
}
