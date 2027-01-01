package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/store"
)

func TestDashboardKPIsAreLinks(t *testing.T) {
	ts, st, c := newTestServer(t)
	ctx := context.Background()
	now := time.Now()
	if _, err := st.UpsertHostDay(ctx, store.HostDay{HostID: "qemu/101", Day: store.Day(now.AddDate(0, 0, -20)), Score: 3, Band: "high", Security: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertHostDay(ctx, store.HostDay{HostID: "qemu/101", Day: store.Day(now), Score: 1, Band: "medium", Security: 2}); err != nil {
		t.Fatal(err)
	}
	if r := post(t, c, ts, "/login", url.Values{"password": {"correct horse"}}, ts.URL); r.StatusCode != http.StatusSeeOther {
		t.Fatal("login")
	}
	kpi := regexp.MustCompile(`<(\w+) class="kpi[ "]`)
	for _, path := range []string{"/", "/?range=90", "/hosts/qemu/101", "/hosts/node/pve1"} {
		code, body := get(t, c, ts.URL+path)
		if code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, code)
		}
		body = workspace(body)
		m := kpi.FindAllStringSubmatch(body, -1)
		if len(m) == 0 && path != "/hosts/node/pve1" {
			t.Errorf("GET %s: no KPI cards", path)
		}
		for _, x := range m {
			if x[1] != "a" {
				t.Errorf("GET %s: KPI card is a <%s>, want <a>", path, x[1])
			}
		}
		if strings.Contains(body, `style="`) {
			t.Errorf("GET %s: inline style breaks the CSP", path)
		}
	}

	_, body := get(t, c, ts.URL+"/")
	body = workspace(body)
	for _, w := range []string{"Exposure trend", `<svg class="area"`, "Most exposed", "Exposure by source", "Recent activity", "Patch compliance", "oldest pending 20d", `class="kpi k-bad"`} {
		if !strings.Contains(body, w) {
			t.Errorf("dashboard: missing %q", w)
		}
	}
	_, body = get(t, c, ts.URL+"/?range=90")
	if !strings.Contains(body, `class="on" aria-current="true">90d`) {
		t.Error("range=90 is not selected")
	}
	_, body = get(t, c, ts.URL+"/hosts/qemu/101")
	for _, w := range []string{"Band changes", "high", "Security updates", `href="/hosts/qemu/101?tab=vulns`} {
		if !strings.Contains(body, w) {
			t.Errorf("host summary: missing %q", w)
		}
	}
	if _, body := get(t, c, ts.URL+"/fragments/active"); !strings.Contains(body, "Recent activity") {
		t.Error("/fragments/active lacks Recent activity")
	}

	// security and fixable filters
	code, body := get(t, c, ts.URL+"/?tab=hosts&f=security")
	if code != 200 || !strings.Contains(workspace(body), ">web01<") || strings.Contains(workspace(body), ">pve1<") {
		t.Errorf("f=security: %d web01 expected, pve1 not", code)
	}
	code, body = get(t, c, ts.URL+"/?tab=hosts&f=fixable")
	if code != 200 || strings.Contains(workspace(body), ">pve1<") {
		t.Errorf("f=fixable listed the unscanned pve1 (%d)", code)
	}
}

func TestBandChanges(t *testing.T) {
	day := func(n int) string { return store.Day(time.Now().AddDate(0, 0, n)) }
	at := func(n int) int64 { return time.Now().AddDate(0, 0, n).Unix() }
	rows := []store.HostDay{
		{Day: day(-10), Band: "critical"},
		{Day: day(-8), Band: "critical"},
		{Day: day(-5), Band: "medium"},
		{Day: day(-2), Band: "high"},
	}
	jobs := []*store.Job{
		{ID: 1, Kind: "apply", Status: "ok", FinishedAt: at(-9)},            // before the window of the change
		{ID: 2, Kind: "apply", Status: "failed", FinishedAt: at(-6)},        // failed: not credited
		{ID: 3, Kind: "container-update", Status: "ok", FinishedAt: at(-6)}, // credited
		{ID: 4, Kind: "scan", Status: "ok", FinishedAt: at(-3)},             // not a patch
	}
	got := bandChanges(rows, jobs)
	if len(got) != 2 {
		t.Fatalf("got %d changes, want 2", len(got))
	}
	if got[0].Day != day(-2) || got[0].Better() || got[0].Job != nil {
		t.Errorf("newest change = %+v", got[0])
	}
	if got[1].From != "critical" || got[1].To != "medium" || !got[1].Better() || got[1].Job == nil || got[1].Job.ID != 3 {
		t.Errorf("older change = %+v", got[1])
	}
}

func TestSvgArea(t *testing.T) {
	var days []store.HostDay
	for i := 0; i < 5; i++ {
		days = append(days, store.HostDay{Day: store.Day(time.Now().AddDate(0, 0, i-4)), OSScore: float64(i), CtrScore: 1, Score: float64(i) + 1})
	}
	svg := string(svgArea(days, []mark{{Day: days[2].Day, Label: "apply"}}))
	for _, w := range []string{`class="area"`, `class="a-os"`, `class="a-ctr"`, `class="mark"`, "▲ apply", "aria-label"} {
		if !strings.Contains(svg, w) {
			t.Errorf("svgArea: missing %q", w)
		}
	}
	if strings.Contains(svg, "style=") {
		t.Error("svgArea uses inline style")
	}
}
