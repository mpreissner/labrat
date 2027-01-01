package risk

import (
	"strings"
	"testing"
)

func TestLeafScore(t *testing.T) {
	cases := []struct {
		f    Finding
		want int
	}{
		{Finding{KEV: true, CVSS: 2}, LeafKEV},
		{Finding{CVSS: 9.8}, LeafCritical},
		{Finding{CVSS: 7.5}, LeafHigh},
		{Finding{CVSS: 3, EPSS: 0.6}, LeafHigh},
		{Finding{CVSS: 5}, LeafMedium},
		{Finding{CVSS: 2}, LeafLow},
		{Finding{}, LeafLow},
		{Finding{CVSS: 9.8, Fixable: false}, LeafCritical}, // unfixed keeps its score
		{Finding{CVSS: 9.8, EPSS: 0.004}, LeafHigh},        // unlikely to be exploited
		{Finding{CVSS: 9.8, EPSS: 0.01}, LeafCritical},
		{Finding{CVSS: 9.8, EPSS: 0.004, KEV: true}, LeafKEV}, // KEV beats EPSS
	}
	for _, c := range cases {
		if got := LeafScore(c.f); got != c.want {
			t.Errorf("LeafScore(%+v) = %d, want %d", c.f, got, c.want)
		}
	}
}

func TestRollup(t *testing.T) {
	cases := []struct {
		name     string
		children []int
		mods     int
		want     int
	}{
		{"empty", nil, 0, 0},
		{"zeros", []int{0, 0}, 0, 0},
		{"single", []int{35}, 0, 35},
		{"below threshold adds nothing", []int{35, 35, 35}, 0, 35},
		{"breadth", []int{80, 60, 60}, 0, 86},
		{"breadth capped", []int{60, 60, 60, 60, 60, 60, 60, 60, 60, 60}, 0, 75},
		{"capped at 100", []int{95, 95, 95, 95, 95, 95}, 0, 100},
		{"modifier", []int{35}, 15, 50},
		{"modifier alone", nil, 30, 30},
	}
	for _, c := range cases {
		if got := Rollup(c.children, c.mods); got != c.want {
			t.Errorf("%s: Rollup = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestFindingsScore(t *testing.T) {
	// many severe but unlikely, unfixed findings: no breadth bonus
	var quiet []Finding
	for range 200 {
		quiet = append(quiet, Finding{CVSS: 9.1, EPSS: 0.002}, Finding{CVSS: 7.5, EPSS: 0.03, Fixable: true})
	}
	if got := FindingsScore(quiet); got != LeafHigh {
		t.Errorf("quiet = %d, want %d", got, LeafHigh)
	}
	// actionable: KEV, EPSS >= 0.1, fixable CVSS >= 9 (EPSS unknown)
	loud := []Finding{{CVSS: 9.8, Fixable: true}, {CVSS: 5, EPSS: 0.4}, {CVSS: 8, EPSS: 0.2}, {CVSS: 9.8}}
	if got := FindingsScore(loud); got != LeafCritical+2*RollupStep {
		t.Errorf("loud = %d", got)
	}
	if got := FindingsScore(nil); got != 0 {
		t.Errorf("empty = %d", got)
	}
	for _, c := range []struct {
		f    Finding
		want bool
	}{
		{Finding{KEV: true}, true},
		{Finding{EPSS: 0.1}, true},
		{Finding{CVSS: 9, Fixable: true}, true},
		{Finding{CVSS: 9}, false},
		{Finding{CVSS: 8.9, Fixable: true, EPSS: 0.09}, false},
	} {
		if got := Actionable(c.f); got != c.want {
			t.Errorf("Actionable(%+v) = %v", c.f, got)
		}
	}
}

func TestBands(t *testing.T) {
	for score, want := range map[int]string{0: "none", 10: "low", 24: "low", 25: "medium", 54: "medium", 55: "high", 79: "high", 80: "critical", 100: "critical"} {
		if got := ExposureBand(score); got != want {
			t.Errorf("ExposureBand(%d) = %s, want %s", score, got, want)
		}
	}
	if Band(0) != "low" {
		t.Error("update risk band of 0 stays low")
	}
}

func TestContainerScore(t *testing.T) {
	crit := []Finding{{CVSS: 9.1}}
	if got := ContainerScore(ContainerInput{Running: true, Findings: crit}); got != 80 {
		t.Errorf("running = %d", got)
	}
	if got := ContainerScore(ContainerInput{Running: true, Escape: []string{"privileged"}, Findings: crit}); got != 90 {
		t.Errorf("escape-prone = %d", got)
	}
	if got := ContainerScore(ContainerInput{Running: false, Escape: []string{"privileged"}, Findings: crit}); got != 45 {
		t.Errorf("stopped escape-prone = %d", got)
	}
	if got := ContainerScore(ContainerInput{Running: true, Escape: []string{"privileged"}}); got != 0 {
		t.Errorf("no findings, no score: %d", got)
	}
}

func TestHostExposure(t *testing.T) {
	e := HostExposure(HostInput{
		OS: []Finding{{CVSS: 5, Fixable: true}, {CVSS: 7.2, Fixable: false}},
		Containers: []ContainerInput{
			{Name: "agent", Running: true, Escape: []string{"docker-sock"}, Findings: []Finding{{KEV: true, CVSS: 8, Fixable: true}}},
			{Name: "old", Running: false, Findings: []Finding{{CVSS: 9.5}}},
		},
	})
	// os 60, agent 95+10=100 (cap), old 80/2=40 → 100 + 3 (one more ≥60) → 100
	if e.Score != 100 || e.Band != "critical" {
		t.Errorf("score %d %s", e.Score, e.Band)
	}
	if e.OS.Fixable != 1 || e.OS.Unfixed != 1 || e.Containers.KEV != 1 || e.Containers.Unfixed != 1 || e.KEV() != 1 || e.Total() != 4 {
		t.Errorf("counts %+v", e)
	}
	if len(e.EscapeProne) != 1 || e.EscapeProne[0] != "agent" {
		t.Errorf("escape %v", e.EscapeProne)
	}
	if !strings.Contains(strings.Join(e.Reasons, "|"), "known to be exploited in container images") {
		t.Errorf("reasons %v", e.Reasons)
	}

	// a clean host is none; unowned executables set a floor and add
	if e := HostExposure(HostInput{}); e.Score != 0 || e.Band != "none" {
		t.Errorf("clean %d %s", e.Score, e.Band)
	}
	if e := HostExposure(HostInput{Unowned: 2}); e.Score != UnownedFloor || e.Band != "medium" {
		t.Errorf("unowned floor %d %s", e.Score, e.Band)
	}
	if e := HostExposure(HostInput{OS: []Finding{{CVSS: 5}}, Unowned: 3, RunningUnowned: 3}); e.Score != 35+UnownedMax {
		t.Errorf("running unowned %d", e.Score)
	}

	// round trip
	if got := ParseExposure(e.JSON()); got.Score != e.Score || got.Containers != e.Containers {
		t.Errorf("round trip %+v", got)
	}
	if got := ParseExposure(""); got.Score != 0 {
		t.Error("empty parse")
	}
}

func TestNodeAndDatacenter(t *testing.T) {
	// privileged LXC at ≥ 60 adds to its node; below threshold it does not
	if got := NodeScore(10, []GuestInput{{Score: 60, PrivilegedLXC: true}}); got != 70 {
		t.Errorf("node = %d", got)
	}
	if got := NodeScore(10, []GuestInput{{Score: 50, PrivilegedLXC: true}}); got != 50 {
		t.Errorf("node below = %d", got)
	}
	if got := NodeScore(0, nil); got != 0 {
		t.Errorf("empty node = %d", got)
	}
	if got := DatacenterScore([]int{70, 62, 20}); got != 73 {
		t.Errorf("dc = %d", got)
	}
}
