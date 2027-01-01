package risk

import (
	"testing"

	"github.com/mpreissner/labrat/internal/collect"
)

func TestVersionJump(t *testing.T) {
	cases := []struct{ a, b, want string }{
		{"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "stable"},
		{"1:3.0.7-27.el9", "1:3.0.7-28.el9_4", "stable"},
		{"257.8-1~deb13u2", "257.13-1~deb13u1", "stable"},
		{"2.41-12", "2.41-12+deb13u6", "stable"},
		{"1.16.2-2", "1.16.6-0+deb13u1", "stable"},
		{"2.39-0ubuntu8.3", "2.39-0ubuntu8.4", "stable"},
		{"255.4-1ubuntu8.4", "255.4-1ubuntu8.6", "stable"},
		{"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5+esm1", "stable"},
		{"115.12.0esr-1~deb12u1", "128.3.0esr-1~deb12u1", "major"},
		{"1:2.0-1~deb12u1", "2:2.0-1~deb12u1", "major"},
		{"3.3.2-r0", "3.3.2-r1", "release"},
		{"2.36-9", "2.36-9.el9", "release"},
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
	if a.Score != 20+15+10 || !a.Critical || !a.InUse || a.Reboot || Band(a.Score) != "medium" {
		t.Errorf("libssl minor: %+v", a)
	}
	k := Assess(collect.Update{Name: "linux-image-amd64", Installed: "6.1.0-1", Candidate: "7.0.0-1", Action: "upgrade"}, nil, false)
	if k.Score != 40+25 || !k.Reboot || Band(k.Score) != "high" {
		t.Errorf("kernel major: %+v", k)
	}
	db := Assess(collect.Update{Name: "postgresql-15", Installed: "15.8-1", Candidate: "16.4-1", Action: "upgrade"}, map[string]bool{"postgresql-15": true}, false)
	if db.Score != 40+25+15 || Band(db.Score) != "critical" {
		t.Errorf("db major: %+v", db)
	}
	low := Assess(collect.Update{Name: "vim", Installed: "9.0-1", Candidate: "9.0-2", Action: "upgrade"}, nil, false)
	if low.Score != 3 || Band(low.Score) != "low" {
		t.Errorf("vim: %+v", low)
	}
	w := Assess(collect.Update{Title: "2024-01 Cumulative Update", Category: "Security Updates", Reboot: true}, nil, true)
	if w.Score != 30 || !w.Reboot {
		t.Errorf("windows: %+v", w)
	}
	capped := Assess(collect.Update{Name: "kernel-core", Installed: "1-1", Candidate: "2-1", Action: "install", Reboot: true}, map[string]bool{"kernel-core": true}, false)
	if capped.Score > 100 || capped.Jump != "new" {
		t.Errorf("install: %+v", capped)
	}
}

// Distribution stable updates to core packages are routine: they stay low
// even when in use and needing a reboot, which are reported but not scored.
func TestAssessStableCore(t *testing.T) {
	for _, u := range []collect.Update{
		{Name: "systemd", Installed: "257.8-1~deb13u2", Candidate: "257.13-1~deb13u1", Action: "upgrade"},
		{Name: "libc6", Source: "glibc", Installed: "2.41-12", Candidate: "2.41-12+deb13u6", Action: "upgrade"},
		{Name: "dbus-daemon", Source: "dbus", Installed: "1.16.2-2", Candidate: "1.16.6-0+deb13u1", Action: "upgrade"},
		{Name: "openssl", Installed: "1:3.0.7-27.el9", Candidate: "1:3.0.7-28.el9_4", Action: "upgrade"},
		{Name: "libsystemd0", Source: "systemd", Installed: "255.4-1ubuntu8.4", Candidate: "255.4-1ubuntu8.6", Action: "upgrade"},
	} {
		a := Assess(u, map[string]bool{u.Name: true}, false)
		if a.Jump != "stable" || a.Score != 3 || Band(a.Score) != "low" || !a.Critical || !a.InUse {
			t.Errorf("%s: %+v", u.Name, a)
		}
		if NeedsReboot(u.Name) && !a.Reboot {
			t.Errorf("%s: reboot not flagged", u.Name)
		}
	}
}

func TestAssessData(t *testing.T) {
	for _, u := range []collect.Update{
		{Name: "tzdata", Installed: "2025b-4+deb13u1", Candidate: "2026f-0+deb13u1", Action: "upgrade"},
		{Name: "ca-certificates", Installed: "2025.2.80_v9.0.305-91.el9", Candidate: "2026.2.92_v9.0.319-90.3.el9_8", Action: "upgrade"},
		{Name: "proxmox-enterprise-support-keyring", Installed: "1.1", Candidate: "1.2", Action: "upgrade"},
	} {
		if a := Assess(u, nil, false); a.Score != 2 || a.Critical {
			t.Errorf("%s: %+v", u.Name, a)
		}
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
