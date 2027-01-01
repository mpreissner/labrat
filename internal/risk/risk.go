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
	Jump     string // major | minor | patch | release | stable | none | unknown | new | removed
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

// dataPackages ship data rather than code (time zones, CA bundles, signing
// keys). Their versions are often dates, so a "major" jump means nothing.
var dataPackages = []string{
	"tzdata", "ca-certificates", "distro-info-data", "publicsuffix", "iso-codes",
}

// IsDataPackage reports whether a package carries only data.
func IsDataPackage(name string) bool {
	return hasPrefix(name, dataPackages) || strings.HasSuffix(name, "-keyring") || strings.HasSuffix(name, "-keyrings")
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

// stableMarker matches the version tags distributions put on maintenance
// builds for an already released stable branch: Debian point/security
// updates (~deb13u1, +deb12u6), Ubuntu SRUs (0ubuntu0.24.04.1, +esm) and
// RHEL-family z-stream errata (.el9_4).
var stableMarker = regexp.MustCompile(`[~+]deb\d+u\d+|ubuntu\d+\.\d+|\+esm\d*|\.el\d+_\d+`)

// IsStableUpdate reports whether the candidate version is a distribution
// maintenance build for a stable release, which is backported and vetted not
// to change behaviour even when the upstream number moves.
func IsStableUpdate(to string) bool { return stableMarker.MatchString(to) }

// VersionJump classifies the change between two package versions. An update
// that keeps the upstream major version and carries a distribution
// stable-update marker is "stable", whatever its upstream minor or patch
// number does: systemd 257.8-1~deb13u2 -> 257.13-1~deb13u1 is a Debian point
// release, not a minor upgrade.
func VersionJump(from, to string) string {
	j := rawJump(from, to)
	switch j {
	case "minor", "patch", "release":
		if IsStableUpdate(to) {
			return "stable"
		}
	}
	return j
}

func rawJump(from, to string) string {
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

var jumpScore = map[string]int{"major": 40, "minor": 20, "patch": 8, "release": 3, "stable": 3, "unknown": 8, "new": 10, "removed": 10}

// coreWeight is what being a core package adds for each kind of change. Core
// packages are the riskiest to change behaviour, but distribution stable
// updates to them are routine and well tested, so the weight follows the size
// of the jump rather than applying to every update.
var coreWeight = map[string]int{"major": 25, "minor": 15, "patch": 5, "unknown": 10, "new": 5, "removed": 15}

// inUseWeight is what a running process using the package adds. Only real
// upstream changes count: for small updates being in use means a service
// restart, which is disruption, not a risk of breakage.
var inUseWeight = map[string]int{"major": 15, "minor": 10}

// Assess scores a single update. The score estimates the chance the update
// breaks something; restarts and reboots it needs are reported as reasons
// and flags but do not raise the score.
func Assess(u collect.Update, inUse map[string]bool, windows bool) Assessment {
	if windows {
		return assessWindows(u)
	}
	var a Assessment
	a.Jump = VersionJump(u.Installed, u.Candidate)
	switch u.Action {
	case "install":
		a.Jump = "new"
	case "remove":
		a.Jump = "removed"
	}
	add := func(n int, why string) {
		if n > 0 {
			a.Score += n
			a.Reasons = append(a.Reasons, fmt.Sprintf("%s (+%d)", why, n))
		} else {
			a.Reasons = append(a.Reasons, why)
		}
	}
	data := IsDataPackage(u.Name) && a.Jump != "removed"
	switch {
	case data:
		add(2, "data-only package (time zones, certificates or keys)")
	case a.Jump == "new":
		add(jumpScore[a.Jump], "new package pulled in")
	case a.Jump == "removed":
		add(jumpScore[a.Jump], "package will be removed")
	case a.Jump == "stable":
		add(jumpScore[a.Jump], "distribution stable update")
	default:
		if s := jumpScore[a.Jump]; s > 0 {
			add(s, a.Jump+" version change")
		}
	}
	if IsCritical(u.Name, u.Source) && !data {
		a.Critical = true
		add(coreWeight[a.Jump], "core system / service package")
	}
	if inUse[u.Name] {
		a.InUse = true
		if w := inUseWeight[a.Jump]; w > 0 {
			add(w, "loaded by a running process")
		} else {
			add(0, "loaded by a running process (restart needed)")
		}
	}
	if u.Reboot || NeedsReboot(u.Name) {
		a.Reboot = true
		add(0, "needs a reboot")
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
		a.Reasons = append(a.Reasons, "needs a reboot")
	}
	return a
}

// Band maps a score to low / medium / high / critical.
func Band(score int) string {
	switch {
	case score < 25:
		return "low"
	case score < 55:
		return "medium"
	case score < 80:
		return "high"
	}
	return "critical"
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
