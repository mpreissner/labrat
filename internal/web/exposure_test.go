package web

import (
	"testing"

	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

func TestExposureRollup(t *testing.T) {
	scan := func(score int, priv bool, e risk.Exposure) *store.Scan {
		e.Score, e.Band = score, risk.ExposureBand(score)
		return &store.Scan{ExposureScore: score, ExposureBand: e.Band, Privileged: priv, Exposure: e.JSON()}
	}
	hosts := []*store.Host{
		{ID: "node/pve1", Name: "pve1", Kind: "node", Node: "pve1", Present: true, Scan: scan(20, false, risk.Exposure{OS: risk.Counts{Fixable: 2}})},
		{ID: "lxc/101", Name: "a", Kind: "lxc", Node: "pve1", Present: true, Scan: scan(70, true, risk.Exposure{Containers: risk.Counts{Unfixed: 3, KEV: 1}, Reasons: []string{"why a"}})},
		{ID: "qemu/102", Name: "b", Kind: "qemu", Node: "pve1", Present: true, Scan: scan(65, false, risk.Exposure{OS: risk.Counts{Fixable: 1}})},
		{ID: "qemu/201", Name: "c", Kind: "qemu", Node: "pve2", Present: true, Scan: scan(40, false, risk.Exposure{})},
		{ID: "qemu/202", Name: "gone", Kind: "qemu", Node: "pve2", Present: false, Scan: scan(99, false, risk.Exposure{})},
		{ID: "qemu/203", Name: "new", Kind: "qemu", Node: "pve2", Present: true},
	}
	d := exposureRollup(hosts)
	if d.Scanned != 4 {
		t.Errorf("scanned %d, want 4", d.Scanned)
	}
	n1 := d.Nodes["pve1"]
	// worst 70, +3 for b at 65, +10 for the privileged LXC at 70
	if n1 == nil || n1.Score != 83 || n1.Band != "critical" || n1.Own == nil || n1.Own.Score != 20 {
		t.Fatalf("pve1 %+v", n1)
	}
	if n1.Guests[0].Name != "a" || n1.Guests[0].Bonus != risk.PrivLXCBonus || n1.Guests[1].Bonus != 0 {
		t.Errorf("pve1 guests %+v", n1.Guests)
	}
	if n2 := d.Nodes["pve2"]; n2.Score != 40 {
		t.Errorf("pve2 %d, want 40 (out of scope hosts carry nothing)", n2.Score)
	}
	// worst node 83, +3 for none: pve2 is under 60
	if d.Score != 83 || d.Band != "critical" {
		t.Errorf("dc %d %s", d.Score, d.Band)
	}
	if d.OS.Fixable != 3 || d.Containers.KEV != 1 || d.Containers.Unfixed != 3 {
		t.Errorf("sources os %+v containers %+v", d.OS, d.Containers)
	}
	if len(d.Top) != 4 || d.Top[0].Name != "a" || d.Top[0].Reasons[0] != "why a" {
		t.Errorf("top %+v", d.Top)
	}
}
