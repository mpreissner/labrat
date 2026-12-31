package risk

import (
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
)

func TestVersionJump(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "release"},
		{"1:3.0.7-27.el9", "1:3.0.7-28.el9_4", "release"},
		{"1:3.0.7-27.el9", "2:3.0.7-27.el9", "major"},
		{"3.0.7-27.el9", "1:3.0.7-27.el9", "major"},
		{"3.3.2-r0", "3.4.0-r0", "minor"},
		{"14.10-1", "15.2-1", "major"},
		{"2.36-9", "2.36.1-1", "patch"},
		{"1.2.3a", "1.2.3b", "patch"},
		{"1.0", "1.0", "none"},
		{"", "1.0", "unknown"},
		{"6.8.0-45.45", "6.8.0-47.47", "release"},
	}
	for _, c := range cases {
		if got := VersionJump(c.a, c.b); got != c.want {
			t.Errorf("%s -> %s = %s want %s", c.a, c.b, got, c.want)
		}
	}
}

func TestAssess(t *testing.T) {
	a := Assess(collect.Update{Name: "libssl3", Source: "openssl", Installed: "3.0.11-1", Candidate: "3.1.0-1", Action: "upgrade"},
		map[string]bool{"libssl3": true}, false)
	if a.Score != 20+25+15 || !a.Critical || !a.InUse || a.Reboot || Band(a.Score) != "high" {
		t.Errorf("%+v", a)
	}
	k := Assess(collect.Update{Name: "linux-image-amd64", Installed: "6.1.0-1", Candidate: "7.0.0-1", Action: "upgrade"}, nil, false)
	if k.Score != 40+25+10 || !k.Reboot {
		t.Errorf("%+v", k)
	}
	low := Assess(collect.Update{Name: "vim", Installed: "9.0-1", Candidate: "9.0-2", Action: "upgrade"}, nil, false)
	if low.Score != 3 || Band(low.Score) != "low" {
		t.Errorf("%+v", low)
	}
	w := Assess(collect.Update{Title: "2024-01 Cumulative Update", Category: "Security Updates", Reboot: true}, nil, true)
	if w.Score != 40 {
		t.Errorf("%+v", w)
	}
	cap := Assess(collect.Update{Name: "kernel-core", Installed: "1-1", Candidate: "2-1", Action: "install", Reboot: true}, map[string]bool{"kernel-core": true}, false)
	if cap.Score > 100 {
		t.Errorf("uncapped %d", cap.Score)
	}
}

func TestHostScore(t *testing.T) {
	if got := HostScore([]int{60, 70, 80, 10}); got != 90 {
		t.Errorf("got %d", got)
	}
	if got := HostScore([]int{98, 99, 100}); got != 100 {
		t.Errorf("cap %d", got)
	}
	if HostScore(nil) != 0 {
		t.Error("empty")
	}
}
