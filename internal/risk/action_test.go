package risk

import (
	"strings"
	"testing"
)

func TestNetHostIsNotAnEscape(t *testing.T) {
	fs := []Finding{{EPSS: 1.0}}
	if v := ContainerValue(ContainerInput{Running: true, Escape: []string{"net-host"}, Findings: fs}); !near(v.Expected, 1.0) {
		t.Errorf("net-host alone: %v, want ×1.0", v.Expected)
	}
	if v := ContainerValue(ContainerInput{Running: true, Escape: []string{"privileged", "net-host"}, Findings: fs}); !near(v.Expected, EscapeFactor) {
		t.Errorf("privileged + net-host: %v, want ×%v", v.Expected, EscapeFactor)
	}
	e := HostExposure(HostInput{Containers: []ContainerInput{{Name: "ost", Running: true, Escape: []string{"net-host"}, Findings: fs}}})
	if len(e.EscapeProne) != 0 {
		t.Errorf("net-host listed as escape-prone: %v", e.EscapeProne)
	}
}

func TestContainerSplit(t *testing.T) {
	fs := []Finding{
		{ID: "a", EPSS: 0.4, Fixable: true},
		{ID: "b", EPSS: 0.2, Fixable: true, KEV: true},
		{ID: "c", EPSS: 0.3}, // no fix anywhere
	}
	c := ContainerInput{Name: "x", Running: false, Escape: []string{"docker-sock"}, Findings: fs}
	total, fix := ContainerSplit(c)
	f := EscapeFactor * StoppedFactor
	if !near(total.Expected, (0.4+1.0+0.3)*f) || total.KEV != 1 {
		t.Errorf("total %+v", total)
	}
	if !near(fix.Expected, (0.4+1.0)*f) || fix.KEV != 1 {
		t.Errorf("fix %+v", fix)
	}
	c.Hold = "awaiting a new image from the maintainer"
	total2, fix2 := ContainerSplit(c)
	if total2 != total || !fix2.IsZero() {
		t.Errorf("a held container: total %+v fix %+v", total2, fix2)
	}
	if fs[0].Hold != "" {
		t.Error("the hold must not write through to the shared image findings")
	}
}

func TestHostExposureAwaiting(t *testing.T) {
	// speedtest: an off-the-shelf image whose fixes the maintainer has not
	// shipped, behind network_mode: host, and nothing from the OS.
	e := HostExposure(HostInput{
		OS: []Finding{{ID: "CVE-os", Pkg: "openssl", EPSS: 0.05, Fixable: true, Hold: "fixable, not offered"}},
		Containers: []ContainerInput{{Name: "ost", Running: true, Escape: []string{"net-host"},
			Hold: "awaiting a new image from the maintainer", Findings: []Finding{
				{ID: "CVE-2025-15467", Pkg: "libssl3", EPSS: 0.75, Fixable: true, Fix: "3.5.5"},
				{ID: "CVE-2025-6965", Pkg: "sqlite-libs", EPSS: 0.6, Fixable: true},
				{ID: "CVE-x", EPSS: 0.6},
			}}},
	})
	if !near(e.Expected, 2.0) || e.Band != "high" {
		t.Errorf("total %v %s, want 2.0 high", e.Expected, e.Band)
	}
	if fx := e.Fixable(); !fx.IsZero() {
		t.Errorf("fixable now %+v, want 0", fx)
	}
	if e.Containers.Awaiting != 2 || e.Containers.Unfixed != 1 || e.Containers.Fixable != 0 || e.OS.Awaiting != 1 || e.Awaiting() != 3 {
		t.Errorf("counts os %+v ctr %+v", e.OS, e.Containers)
	}
	if lvl, _ := Action(e.Value(), e.Fixable()); lvl != "" {
		t.Errorf("flag %q for a host with nothing applicable", lvl)
	}
	if !AwaitingUpstream(e.Value(), e.Fixable()) {
		t.Error("want awaiting upstream")
	}
	if !strings.Contains(e.Why, "nothing applicable yet: awaiting a new image from the maintainer") {
		t.Errorf("why %q", e.Why)
	}
	if len(e.Holds) != 2 || !strings.Contains(strings.Join(e.Holds, "|"), "container ost: awaiting a new image") {
		t.Errorf("holds %q", e.Holds)
	}
	// round trip keeps the split; old JSON reads with zeros
	if got := ParseExposure(e.JSON()); got.Awaiting() != 3 || !got.Fixable().IsZero() {
		t.Errorf("round trip %+v", got)
	}
	if old := ParseExposure(`{"expected":2.9,"band":"high","os":{"fixable":3,"unfixed":1,"kev":0,"actionable":0,"expected":0.1}}`); old.OS.Fixable != 3 || !old.Fixable().IsZero() {
		t.Errorf("old JSON %+v", old)
	}
}

func TestActionTable(t *testing.T) {
	for _, c := range []struct {
		name       string
		total, fix Value
		level      string
		label      string
	}{
		{"fixable KEV", Value{1, 2}, Value{1, 1}, "bad", ActNow},
		{"critical fixable", Value{6, 0}, Value{5, 0}, "bad", ActNow},
		{"unfixed KEV", Value{1, 1}, Value{0.3, 0}, "warn", Mitigate},
		{"unfixed KEV beats high fixable", Value{4, 1}, Value{3, 0}, "warn", Mitigate},
		{"high fixable", Value{3, 0}, Value{2, 0}, "warn", NeedsAttention},
		{"critical but awaiting", Value{9, 0}, Value{0.4, 0}, "", ""},
		{"medium fixable", Value{1.5, 0}, Value{1.5, 0}, "", ""},
	} {
		lvl, label := Action(c.total, c.fix)
		if lvl != c.level || label != c.label {
			t.Errorf("%s: %q %q, want %q %q", c.name, lvl, label, c.level, c.label)
		}
	}
	if AwaitingUpstream(Value{0.4, 0}, Value{}) {
		t.Error("low total is not awaiting anything worth saying")
	}
	if AwaitingUpstream(Value{3, 0}, Value{0.6, 0}) {
		t.Error("0.6 fixable now is not awaiting")
	}
}
