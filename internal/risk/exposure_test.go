package risk

import (
	"math"
	"strings"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestLeafValue(t *testing.T) {
	cases := []struct {
		f    Finding
		want float64
	}{
		{Finding{KEV: true, CVSS: 2}, 1},
		{Finding{KEV: true, EPSS: 0.004}, 1}, // KEV beats EPSS
		{Finding{CVSS: 9.8, EPSS: 0.004}, 0.004},
		{Finding{CVSS: 3, EPSS: 0.6}, 0.6},
		{Finding{CVSS: 9.8}, 0},                    // EPSS unknown adds nothing
		{Finding{EPSS: 0.3, Fixable: false}, 0.3}, // unfixed keeps its value
	}
	for _, c := range cases {
		if got := LeafValue(c.f); !near(got, c.want) {
			t.Errorf("LeafValue(%+v) = %v, want %v", c.f, got, c.want)
		}
	}
}

func TestFindingsValue(t *testing.T) {
	// hundreds of unlikely findings add up to little
	var quiet []Finding
	for range 300 {
		quiet = append(quiet, Finding{CVSS: 7.5, EPSS: 0.001})
	}
	if v := FindingsValue(quiet); !near(v.Expected, 0.3) || v.KEV != 0 || v.Band() != "low" {
		t.Errorf("quiet = %+v %s", v, v.Band())
	}
	v := FindingsValue([]Finding{{KEV: true}, {EPSS: 0.5}, {EPSS: 0.25}})
	if !near(v.Expected, 1.75) || v.KEV != 1 || v.Band() != "critical" {
		t.Errorf("loud = %+v %s", v, v.Band())
	}
	if v := FindingsValue(nil); !v.IsZero() || v.Band() != "none" {
		t.Errorf("empty = %+v", v)
	}
	for _, c := range []struct {
		f    Finding
		want bool
	}{
		{Finding{KEV: true}, true},
		{Finding{EPSS: 0.1}, true},
		{Finding{CVSS: 9, Fixable: true}, false},
		{Finding{EPSS: 0.09}, false},
	} {
		if got := Actionable(c.f); got != c.want {
			t.Errorf("Actionable(%+v) = %v", c.f, got)
		}
	}
}

func TestBands(t *testing.T) {
	for _, c := range []struct {
		x    float64
		kev  int
		want string
	}{
		{0, 0, "none"}, {0.0001, 0, "low"}, {0.49, 0, "low"}, {0.5, 0, "medium"}, {1.99, 0, "medium"},
		{2, 0, "high"}, {4.99, 0, "high"}, {5, 0, "critical"}, {500, 0, "critical"}, {0.2, 1, "critical"},
	} {
		if got := ExposureBand(c.x, c.kev); got != c.want {
			t.Errorf("ExposureBand(%v, %d) = %s, want %s", c.x, c.kev, got, c.want)
		}
	}
	if Band(0) != "low" {
		t.Error("update risk band of 0 stays low")
	}
	for x, want := range map[float64]string{0: "0", 0.01: "<0.1", 0.2: "0.2", 1.94: "1.9", 9.96: "10", 37.05: "37"} {
		if got := FormatExpected(x); got != want {
			t.Errorf("FormatExpected(%v) = %s, want %s", x, got, want)
		}
	}
}

func TestContainerValue(t *testing.T) {
	fs := []Finding{{EPSS: 0.4}, {EPSS: 0.4}}
	if v := ContainerValue(ContainerInput{Running: true, Findings: fs}); !near(v.Expected, 0.8) {
		t.Errorf("running = %v", v)
	}
	if v := ContainerValue(ContainerInput{Running: true, Escape: []string{"privileged"}, Findings: fs}); !near(v.Expected, 1.2) {
		t.Errorf("escape = %v", v)
	}
	if v := ContainerValue(ContainerInput{Running: false, Escape: []string{"privileged"}, Findings: fs}); !near(v.Expected, 0.6) {
		t.Errorf("stopped escape = %v", v)
	}
	if v := ContainerValue(ContainerInput{Running: false, Findings: []Finding{{KEV: true}}}); v.KEV != 1 || !near(v.Expected, 0.5) || v.Band() != "critical" {
		t.Errorf("stopped KEV = %+v", v)
	}
	if v := ContainerValue(ContainerInput{Running: true, Escape: []string{"privileged"}}); !v.IsZero() {
		t.Errorf("no findings, no value: %v", v)
	}
}

func TestHostExposure(t *testing.T) {
	e := HostExposure(HostInput{
		OS: []Finding{{CVSS: 5, EPSS: 0.2, Fixable: true}, {CVSS: 7.2, EPSS: 0.5, Fixable: false}},
		Containers: []ContainerInput{
			{Name: "agent", Running: true, Escape: []string{"docker-sock"}, Findings: []Finding{{KEV: true, CVSS: 8, Fixable: true}}},
			{Name: "old", Running: false, Findings: []Finding{{CVSS: 9.5, EPSS: 0.8}}},
		},
	})
	// os 0.7, agent 1×1.5, old 0.8×0.5 → 2.6, and critical for the KEV
	if !near(e.OS.Expected, 0.7) || !near(e.Containers.Expected, 1.9) || !near(e.Expected, 2.6) || e.Band != "critical" {
		t.Errorf("exposure %+v", e)
	}
	if e.OS.Fixable != 1 || e.OS.Unfixed != 1 || e.OS.Actionable != 2 || e.Containers.KEV != 1 || e.Containers.Unfixed != 1 || e.KEV() != 1 || e.Total() != 4 {
		t.Errorf("counts %+v", e)
	}
	if len(e.EscapeProne) != 1 || e.EscapeProne[0] != "agent" {
		t.Errorf("escape %v", e.EscapeProne)
	}
	rs := strings.Join(e.Reasons, "|")
	for _, want := range []string{"known to be exploited in container images", "OS packages: ≈0.7 likely exploitable", "container agent: ≈1.5"} {
		if !strings.Contains(rs, want) {
			t.Errorf("reasons %v, want %q", e.Reasons, want)
		}
	}

	if e := HostExposure(HostInput{}); e.Expected != 0 || e.Band != "none" {
		t.Errorf("clean %v %s", e.Expected, e.Band)
	}
	// unowned executables add fixed points, capped
	if e := HostExposure(HostInput{Unowned: 2}); !near(e.Expected, 2*UnownedPoints) || e.Band != "medium" {
		t.Errorf("unowned %v %s", e.Expected, e.Band)
	}
	if e := HostExposure(HostInput{OS: []Finding{{EPSS: 0.1}}, Unowned: 3, RunningUnowned: 2}); !near(e.Expected, 0.1+2*RunningUnownedPoints+UnownedPoints) {
		t.Errorf("running unowned %v", e.Expected)
	}
	if e := HostExposure(HostInput{Unowned: 100, RunningUnowned: 100}); !near(e.Expected, UnownedMax) {
		t.Errorf("unowned cap %v", e.Expected)
	}

	if got := ParseExposure(e.JSON()); got.Expected != e.Expected || got.Containers != e.Containers {
		t.Errorf("round trip %+v", got)
	}
	if got := ParseExposure(""); got.Expected != 0 {
		t.Errorf("empty parse %+v", got)
	}
}

func TestNodeAndDatacenter(t *testing.T) {
	own := Value{Expected: 1}
	if v := NodeValue(own, []GuestInput{{Value: Value{Expected: 2}, PrivilegedLXC: true}, {Value: Value{Expected: 0.5, KEV: 1}}}); !near(v.Expected, 4.5) || v.KEV != 1 {
		t.Errorf("node %+v", v)
	}
	if v := NodeValue(Value{}, nil); !v.IsZero() {
		t.Errorf("empty node %+v", v)
	}
	if v := DatacenterValue([]Value{{Expected: 3}, {Expected: 1.5, KEV: 2}}); !near(v.Expected, 4.5) || v.KEV != 2 || v.Band() != "critical" {
		t.Errorf("dc %+v", v)
	}
}
