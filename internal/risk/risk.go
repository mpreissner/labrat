// Package risk scores how likely an update is to break what runs on a host.
package risk

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/mpreissner/labrat/internal/collect"
)

// Assessment is the heuristic verdict for one update.
type Assessment struct {
	Score    int
	Jump     string // major | minor | patch | release | none | unknown
	Critical bool
	InUse    bool
	Reboot   bool
	Reasons  []string
}

var criticalPrefixes = []string{
	"linux-image", "linux-lts", "linux-virt", "kernel", "pve-kernel", "proxmox-kernel",
	"libc6", "glibc", "musl",
	"openssl", "libssl",
	"systemd", "libsystemd", "udev", "openrc", "dbus",
	"python3", "libpython", "openjdk", "java-", "nodejs", "php",
	"docker", "containerd", "runc", "podman",
	"postgresql", "mariadb", "mysql", "redis", "mongodb",
	"nginx", "apache2", "httpd", "haproxy", "caddy",
	"pve-", "proxmox-", "qemu-server", "lxc-pve", "zfs", "libzfs", "ceph",
	"grub", "shim", "initramfs", "dracut", "mkinitfs",
	"openssh",
}

var rebootPrefixes = []string{
	"linux-image", "linux-lts", "linux-virt", "kernel", "pve-kernel", "proxmox-kernel",
	"libc6", "glibc", "musl", "systemd", "dbus", "intel-microcode", "amd64-microcode", "linux-firmware",
}

func hasPrefix(name string, list []string) bool {
	for _, p := range list {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// IsCritical reports whether a package is core infrastructure.
func IsCritical(name, source string) bool {
	return hasPrefix(name, criticalPrefixes) || (source != "" && hasPrefix(source, criticalPrefixes))
}

// NeedsReboot reports whether updating this Linux package needs a reboot to take effect.
func NeedsReboot(name string) bool { return hasPrefix(name, rebootPrefixes) }

var digits = regexp.MustCompile(`\d+`)

// VersionJump classifies the change between two package versions.
func VersionJump(from, to string) string {
	if from == "" || to == "" {
		return "unknown"
	}
	if from == to {
		return "none"
	}
	fe, fv := splitEpoch(from)
	te, tv := splitEpoch(to)
	if fe != te {
		return "major"
	}
	fu, fr := splitRelease(fv)
	tu, tr := splitRelease(tv)
	if fu == tu {
		if fr != tr {
			return "release"
		}
		return "none"
	}
	a, b := digits.FindAllString(fu, -1), digits.FindAllString(tu, -1)
	for i := 0; i < len(a) || i < len(b); i++ {
		if i >= len(a) || i >= len(b) || num(a[i]) != num(b[i]) {
			switch i {
			case 0:
				return "major"
			case 1:
				return "minor"
			default:
				return "patch"
			}
		}
	}
	return "patch" // same numbers, different suffix (e.g. 1.2.3a -> 1.2.3b)
}

func num(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func splitEpoch(v string) (string, string) {
	if i := strings.IndexByte(v, ':'); i > 0 {
		if _, err := strconv.Atoi(v[:i]); err == nil {
			return v[:i], v[i+1:]
		}
	}
	return "0", v
}

func splitRelease(v string) (string, string) {
	if i := strings.LastIndexByte(v, '-'); i > 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

var jumpScore = map[string]int{"major": 40, "minor": 20, "patch": 8, "release": 3, "unknown": 8}

// Assess scores a single update.
func Assess(u collect.Update, inUse map[string]bool, windows bool) Assessment {
	var a Assessment
	if windows {
		return assessWindows(u)
	}
	a.Jump = VersionJump(u.Installed, u.Candidate)
	switch u.Action {
	case "install":
		a.Jump = "new"
		a.Score += 10
		a.Reasons = append(a.Reasons, "new package pulled in (+10)")
	case "remove":
		a.Jump = "removed"
		a.Score += 10
		a.Reasons = append(a.Reasons, "package will be removed (+10)")
	default:
		if s := jumpScore[a.Jump]; s > 0 {
			a.Score += s
			a.Reasons = append(a.Reasons, fmt.Sprintf("%s version change (+%d)", a.Jump, s))
		}
	}
	if IsCritical(u.Name, u.Source) {
		a.Critical = true
		a.Score += 25
		a.Reasons = append(a.Reasons, "core system / service package (+25)")
	}
	if inUse[u.Name] {
		a.InUse = true
		a.Score += 15
		a.Reasons = append(a.Reasons, "loaded by a running process (+15)")
	}
	if u.Reboot || NeedsReboot(u.Name) {
		a.Reboot = true
		a.Score += 10
		a.Reasons = append(a.Reasons, "needs a reboot (+10)")
	}
	a.Score = min(a.Score, 100)
	return a
}

func assessWindows(u collect.Update) Assessment {
	a := Assessment{Jump: "n/a"}
	t, c := strings.ToLower(u.Title), strings.ToLower(u.Category)
	switch {
	case strings.Contains(t, "feature update") || strings.Contains(c, "upgrades"):
		a.Score, a.Critical = 70, true
		a.Reasons = append(a.Reasons, "Windows feature update (70)")
	case strings.Contains(c, "driver"):
		a.Score = 50
		a.Reasons = append(a.Reasons, "driver update (50)")
	case strings.Contains(t, "cumulative"):
		a.Score, a.Critical = 30, true
		a.Reasons = append(a.Reasons, "cumulative update (30)")
	case strings.Contains(c, "definition"):
		a.Score = 5
		a.Reasons = append(a.Reasons, "definition update (5)")
	default:
		a.Score = 15
		a.Reasons = append(a.Reasons, "standard update (15)")
	}
	if u.Reboot {
		a.Reboot = true
		a.Score += 10
		a.Reasons = append(a.Reasons, "needs a reboot (+10)")
	}
	a.Score = min(a.Score, 100)
	return a
}

// Band maps a score to low / medium / high.
func Band(score int) string {
	switch {
	case score < 25:
		return "low"
	case score < 55:
		return "medium"
	}
	return "high"
}

// HostScore combines per-update scores: the worst update, plus 5 for every
// additional high-risk update, capped at 100.
func HostScore(scores []int) int {
	best, highs := 0, 0
	for _, s := range scores {
		best = max(best, s)
		if s >= 55 {
			highs++
		}
	}
	if highs > 1 {
		best += 5 * (highs - 1)
	}
	return min(best, 100)
}
