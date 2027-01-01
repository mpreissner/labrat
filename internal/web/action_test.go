package web

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mpreissner/labrat/internal/patch"
	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// A high exposure with nothing fixable now raises no flag: the card says
// the fix is awaited upstream instead of asking to act.
func TestExposureKPIActionable(t *testing.T) {
	k := exposureKPI(risk.Value{Expected: 2.9}, risk.Value{}, "", nil)
	if k.Level != "" || k.Flag() != "" {
		t.Errorf("awaiting-only exposure flagged: %q %q", k.Level, k.Flag())
	}
	if !strings.Contains(k.Sub, "awaiting upstream fix") || !strings.Contains(k.Sub, "high") {
		t.Errorf("sub = %q", k.Sub)
	}
	if k := exposureKPI(risk.Value{Expected: 6}, risk.Value{Expected: 5.5}, "", nil); k.Level != "bad" || k.Flag() != risk.ActNow {
		t.Errorf("fixable critical: %q %q", k.Level, k.Flag())
	}
	if k := exposureKPI(risk.Value{Expected: 3}, risk.Value{Expected: 2.5}, "", nil); k.Level != "warn" || k.Flag() != risk.NeedsAttention {
		t.Errorf("fixable high: %q %q", k.Level, k.Flag())
	}
	if k := exposureKPI(risk.Value{Expected: 1, KEV: 1}, risk.Value{}, "", nil); k.Level != "warn" || k.Flag() != risk.Mitigate {
		t.Errorf("unfixed KEV: %q %q", k.Level, k.Flag())
	}
}

func TestKEVKPI(t *testing.T) {
	if k := kevKPI("Known exploited", "", "", 2, 1, nil); k.Level != "bad" || k.Flag() != risk.ActNow {
		t.Errorf("fixable KEV: %q %q", k.Level, k.Flag())
	}
	if k := kevKPI("Known exploited", "s", "", 1, 0, nil); k.Level != "warn" || k.Flag() != risk.Mitigate || !strings.Contains(k.Sub, "no fix applicable yet") {
		t.Errorf("unfixed KEV: %q %q %q", k.Level, k.Flag(), k.Sub)
	}
	if k := kevKPI("Known exploited", "", "", 0, 0, nil); k.Level != "" {
		t.Errorf("no KEV flagged %q", k.Level)
	}
}

func TestActionableHostFilter(t *testing.T) {
	sc := &store.Scan{}
	item := func(total, fix risk.Value) hostItem {
		return hostItem{Host: &store.Host{Scan: sc}, X: &hostExposure{Value: total, Fix: fix}}
	}
	now := time.Now()
	if item(risk.Value{Expected: 2.9}, risk.Value{}).matches("actionable", now) {
		t.Error("awaiting-only host is actionable")
	}
	if !item(risk.Value{Expected: 2.9}, risk.Value{Expected: 0.6}).matches("actionable", now) {
		t.Error("fixable host is not actionable")
	}
	if !item(risk.Value{Expected: 1, KEV: 1}, risk.Value{}).matches("actionable", now) {
		t.Error("KEV host is not actionable")
	}
}

func TestVulnFixFilters(t *testing.T) {
	fixed := &rollVuln{Vuln: store.Vuln{ID: "A"}, Hosts: make([]rollHost, 1)}
	fixed.tally(true, "")
	waiting := &rollVuln{Vuln: store.Vuln{ID: "B"}, Hosts: make([]rollHost, 2)}
	waiting.tally(false, patch.HoldMaintainer)
	waiting.tally(false, patch.HoldMaintainer)
	open := &rollVuln{Vuln: store.Vuln{ID: "C"}, Hosts: make([]rollHost, 1)}
	open.tally(false, "")
	if waiting.Awaiting != 2 || len(waiting.Holds) != 1 || waiting.Unfixed() != 0 || open.Unfixed() != 1 {
		t.Fatalf("tally: %+v %+v", waiting, open)
	}
	roll := []*rollVuln{fixed, waiting, open}
	for fix, want := range map[string]string{"fixable": "A", "awaiting": "B", "open": "C"} {
		out, _ := filterVulns(roll, newQuery(httptest.NewRequest("GET", "/?tab=vulns&fix="+fix, nil), "vulns"))
		if len(out) != 1 || out[0].ID != want {
			var ids []string
			for _, v := range out {
				ids = append(ids, v.ID)
			}
			t.Errorf("fix=%s: %v, want [%s]", fix, ids, want)
		}
	}
}

// The fixable-now line starts on the first day it was recorded.
func TestTrendFixLine(t *testing.T) {
	days := []store.HostDay{
		{Day: "2026-12-29", OSScore: 1, FixScore: -1},
		{Day: "2026-12-30", OSScore: 1, FixScore: -1},
		{Day: "2026-12-31", OSScore: 1, FixScore: 0.4},
		{Day: "2027-01-01", OSScore: 1, FixScore: 0.1},
	}
	svg := string(svgArea(days, nil))
	i := strings.Index(svg, `class="l-fix" points="`)
	if i < 0 {
		t.Fatalf("no fixable-now line: %s", svg)
	}
	pts := svg[i+len(`class="l-fix" points="`):]
	pts = pts[:strings.Index(pts, `"`)]
	if n := len(strings.Fields(pts)); n != 2 {
		t.Errorf("line has %d points, want 2: %q", n, pts)
	}
	days[2].FixScore = -1
	if strings.Contains(string(svgArea(days, nil)), "l-fix") {
		t.Error("line drawn from one recorded day")
	}
}
