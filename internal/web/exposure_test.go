package web

import (
	"math"
	"testing"

	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

func TestExposureRollup(t *testing.T) {
	scan := func(x float64, priv bool, e risk.Exposure) *store.Scan {
		e.Expected = x
		e.Band = e.Value().Band()
		return &store.Scan{ExposureValue: x, ExposureBand: e.Band, Privileged: priv, Exposure: e.JSON()}
	}
	hosts := []*store.Host{
		{ID: "node/pve1", Name: "pve1", Kind: "node", Node: "pve1", Present: true, Scan: scan(1, false, risk.Exposure{OS: risk.Counts{Fixable: 2, Expected: 1}})},
		{ID: "lxc/101", Name: "a", Kind: "lxc", Node: "pve1", Present: true, Scan: scan(2, true, risk.Exposure{Containers: risk.Counts{Unfixed: 3, KEV: 1, Expected: 2}, Reasons: []string{"why a"}})},
		{ID: "qemu/102", Name: "b", Kind: "qemu", Node: "pve1", Present: true, Scan: scan(2.5, false, risk.Exposure{OS: risk.Counts{Fixable: 1, Expected: 2.5}})},
		{ID: "qemu/201", Name: "c", Kind: "qemu", Node: "pve2", Present: true, Scan: scan(0.4, false, risk.Exposure{})},
		{ID: "qemu/202", Name: "gone", Kind: "qemu", Node: "pve2", Present: false, Scan: scan(99, false, risk.Exposure{})},
		{ID: "qemu/203", Name: "new", Kind: "qemu", Node: "pve2", Present: true},
	}
	d := exposureRollup(hosts)
	if d.Scanned != 4 {
		t.Errorf("scanned %d, want 4", d.Scanned)
	}
	n1 := d.Nodes["pve1"]
	// 1 own + 2 × 1.5 for the privileged LXC + 2.5; critical for a's KEV
	if n1 == nil || !near(n1.Value.Expected, 6.5) || n1.Value.KEV != 1 || n1.Band != "critical" || n1.Own == nil || n1.Own.Value.Expected != 1 {
		t.Fatalf("pve1 %+v", n1)
	}
	// guests by what they add: a adds 3, b 2.5
	if n1.Guests[0].Name != "a" || !near(n1.Guests[0].Adds.Expected, 3) || n1.Guests[1].Adds != n1.Guests[1].Value {
		t.Errorf("pve1 guests %+v", n1.Guests)
	}
	if n2 := d.Nodes["pve2"]; !near(n2.Value.Expected, 0.4) || n2.Band != "low" {
		t.Errorf("pve2 %+v, want 0.4 low (out of scope hosts carry nothing)", n2.Value)
	}
	if !near(d.Value.Expected, 6.9) || d.Band != "critical" {
		t.Errorf("dc %+v %s", d.Value, d.Band)
	}
	if d.OS.Fixable != 3 || d.Containers.KEV != 1 || d.Containers.Unfixed != 3 || !near(d.OS.Expected, 3.5) {
		t.Errorf("sources os %+v containers %+v", d.OS, d.Containers)
	}
	// KEV first, then by value
	if len(d.Top) != 4 || d.Top[0].Name != "a" || d.Top[1].Name != "b" || d.Top[0].Reasons[0] != "why a" {
		t.Errorf("top %+v", d.Top)
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }
