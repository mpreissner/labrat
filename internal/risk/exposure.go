package risk

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Exposure is the security measure: how much exploitable weakness a host,
// node or datacenter carries right now, whatever package manager, container
// or environment it sits in. Update risk (Assess, HostScore) is the other
// measure: how likely applying the pending updates is to break something.

// Leaf scores: one vulnerability finding.
const (
	LeafKEV      = 95 // listed in CISA KEV
	LeafCritical = 80 // CVSS >= 9
	LeafHigh     = 60 // CVSS >= 7, or EPSS >= 0.5
	LeafMedium   = 35 // CVSS >= 4
	LeafLow      = 10 // anything else
)

// EPSS thresholds (FIRST's probability of exploitation in the next 30 days).
// FIRST never publishes a score of exactly 0, so 0 means "not known" and
// never lowers a score.
const (
	// EPSSUnlikely: a CVSS >= 9 finding below this is scored high, not
	// critical: severe on paper, but nobody is expected to exploit it.
	EPSSUnlikely = 0.01
	// EPSSActionable: a finding at or above this counts toward the breadth
	// bonus whatever its CVSS.
	EPSSActionable = 0.1
)

// Roll-up weights.
const (
	// RollupThreshold is the child score that counts toward the breadth bonus.
	RollupThreshold = 60
	// RollupStep is added per additional child at or above the threshold.
	RollupStep = 3
	// RollupStepMax caps the breadth bonus.
	RollupStepMax = 15
	// EscapeBonus is added to a container whose image has findings and whose
	// runtime settings make a breakout reach the host.
	EscapeBonus = 10
	// PrivLXCBonus is added to a node per privileged LXC guest that scores
	// at or above RollupThreshold: root in that guest is root on the node.
	PrivLXCBonus = 10
	// UnownedBonus is added to a host per running unowned executable.
	UnownedBonus = 15
	// UnownedMax caps the unowned-executable bonus.
	UnownedMax = 30
	// UnownedFloor is the least exposure of a host with unowned executables.
	UnownedFloor = 25
)

// Finding is one vulnerability, wherever it was found.
type Finding struct {
	CVSS    float64
	EPSS    float64
	KEV     bool
	Fixable bool // a fix is available (a pending update, a newer package)
}

// LeafScore scores one finding. Unfixed findings keep their score: there
// being no fix does not make a vulnerability less exploitable. A CVSS >= 9
// finding with a known EPSS below EPSSUnlikely is scored high.
func LeafScore(f Finding) int {
	switch {
	case f.KEV:
		return LeafKEV
	case f.CVSS >= 9 && (f.EPSS == 0 || f.EPSS >= EPSSUnlikely):
		return LeafCritical
	case f.CVSS >= 7 || f.EPSS >= 0.5:
		return LeafHigh
	case f.CVSS >= 4:
		return LeafMedium
	}
	return LeafLow
}

// Actionable reports whether a finding counts toward the breadth bonus: it
// is known to be exploited, likely to be exploited, or critical and fixable.
// Hundreds of low-probability findings are normal on any distro and must not
// push every host to critical.
func Actionable(f Finding) bool {
	return f.KEV || f.EPSS >= EPSSActionable || (f.Fixable && f.CVSS >= 9)
}

// FindingsScore rolls up one source's findings: the worst leaf, plus
// RollupStep for every actionable finding beyond the first (at most
// RollupStepMax), capped at 100.
func FindingsScore(fs []Finding) int {
	best, act := 0, 0
	for _, f := range fs {
		best = max(best, LeafScore(f))
		if Actionable(f) {
			act++
		}
	}
	if act > 1 {
		best += min(RollupStep*(act-1), RollupStepMax)
	}
	return min(best, 100)
}

// Rollup combines child scores: the worst child, plus RollupStep for every
// additional child at or above RollupThreshold (at most RollupStepMax), plus
// modifiers, capped at 100.
func Rollup(children []int, modifiers int) int {
	best, highs := 0, 0
	for _, s := range children {
		best = max(best, s)
		if s >= RollupThreshold {
			highs++
		}
	}
	if highs > 1 {
		best += min(RollupStep*(highs-1), RollupStepMax)
	}
	if best == 0 && modifiers <= 0 {
		return 0
	}
	return max(0, min(best+modifiers, 100))
}

// ExposureBand is Band, or "none" for a host with no exposure at all.
func ExposureBand(score int) string {
	if score <= 0 {
		return "none"
	}
	return Band(score)
}

// Counts tallies the findings of one source.
type Counts struct {
	Fixable    int `json:"fixable"`
	Unfixed    int `json:"unfixed"`
	KEV        int `json:"kev"`
	Actionable int `json:"actionable"`
	Score      int `json:"score"`
}

func (c Counts) Total() int { return c.Fixable + c.Unfixed }

func (c *Counts) add(f Finding) {
	if f.Fixable {
		c.Fixable++
	} else {
		c.Unfixed++
	}
	if f.KEV {
		c.KEV++
	}
	if Actionable(f) {
		c.Actionable++
	}
}

// Exposure is a host's exposure with the facts behind it, as stored on the
// scan (JSON) and shown in the UI and reviews.
type Exposure struct {
	Score          int      `json:"score"`
	Band           string   `json:"band"`
	OS             Counts   `json:"os"`
	Containers     Counts   `json:"containers"`
	Software       Counts   `json:"software"`
	EscapeProne    []string `json:"escape_prone,omitempty"` // containers with findings that can reach the host
	Unowned        int      `json:"unowned,omitempty"`
	RunningUnowned int      `json:"running_unowned,omitempty"`
	PrivilegedLXC  bool     `json:"privileged_lxc,omitempty"`
	Reasons        []string `json:"reasons,omitempty"`
}

// KEV is the number of known-exploited findings from every source.
func (e Exposure) KEV() int { return e.OS.KEV + e.Containers.KEV + e.Software.KEV }

// Total is the number of findings from every source.
func (e Exposure) Total() int { return e.OS.Total() + e.Containers.Total() + e.Software.Total() }

// JSON encodes e for storage.
func (e Exposure) JSON() string {
	b, _ := json.Marshal(e)
	return string(b)
}

// ParseExposure decodes a stored exposure; an empty or bad value is zero.
func ParseExposure(s string) Exposure {
	var e Exposure
	_ = json.Unmarshal([]byte(s), &e)
	return e
}

// ContainerInput is one container on a host.
type ContainerInput struct {
	Name     string
	Running  bool
	Escape   []string // privileged, pid-host, net-host, docker-sock, cap-sys-admin
	Findings []Finding
}

// ContainerScore scores a container: its image's findings, plus EscapeBonus
// when it is escape-prone; a stopped container counts half.
func ContainerScore(c ContainerInput) int {
	s := FindingsScore(c.Findings)
	if s > 0 && len(c.Escape) > 0 {
		s = min(s+EscapeBonus, 100)
	}
	if !c.Running {
		s /= 2
	}
	return s
}

// HostInput is everything a host's exposure is computed from.
type HostInput struct {
	OS             []Finding
	Containers     []ContainerInput
	Software       []Finding // venvs, manual installs (off-manager inventory)
	Unowned        int
	RunningUnowned int
	PrivilegedLXC  bool
}

// HostExposure rolls a host's findings up into its exposure.
func HostExposure(in HostInput) Exposure {
	var e Exposure
	e.PrivilegedLXC = in.PrivilegedLXC
	e.Unowned, e.RunningUnowned = in.Unowned, in.RunningUnowned

	for _, f := range in.OS {
		e.OS.add(f)
	}
	e.OS.Score = FindingsScore(in.OS)

	for _, f := range in.Software {
		e.Software.add(f)
	}
	e.Software.Score = FindingsScore(in.Software)

	children := []int{e.OS.Score, e.Software.Score}
	type scored struct {
		name  string
		score int
	}
	var worst []scored
	for _, c := range in.Containers {
		for _, f := range c.Findings {
			e.Containers.add(f)
		}
		s := ContainerScore(c)
		children = append(children, s)
		e.Containers.Score = max(e.Containers.Score, s)
		if s > 0 && len(c.Escape) > 0 {
			e.EscapeProne = append(e.EscapeProne, c.Name)
		}
		if s > 0 {
			worst = append(worst, scored{c.Name, s})
		}
	}

	mods := min(UnownedBonus*in.RunningUnowned, UnownedMax)
	e.Score = Rollup(children, mods)
	if in.Unowned > 0 {
		e.Score = max(e.Score, UnownedFloor)
	}
	e.Band = ExposureBand(e.Score)

	// reasons, worst first
	if n := e.OS.KEV; n > 0 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("%s known to be exploited in OS packages", plural(n, "vulnerability", "vulnerabilities")))
	}
	if n := e.Containers.KEV; n > 0 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("%s known to be exploited in container images", plural(n, "vulnerability", "vulnerabilities")))
	}
	if n := e.Software.KEV; n > 0 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("%s known to be exploited in software outside the package manager", plural(n, "vulnerability", "vulnerabilities")))
	}
	if len(e.EscapeProne) > 0 {
		e.Reasons = append(e.Reasons, "escape-prone containers with findings: "+strings.Join(e.EscapeProne, ", "))
	}
	if in.RunningUnowned > 0 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("%s running that no package owns", plural(in.RunningUnowned, "executable", "executables")))
	} else if in.Unowned > 0 {
		e.Reasons = append(e.Reasons, fmt.Sprintf("%s that no package owns", plural(in.Unowned, "executable", "executables")))
	}
	if e.OS.Score >= RollupThreshold {
		e.Reasons = append(e.Reasons, fmt.Sprintf("OS packages score %d (%d actionable of %d: %d fixable, %d unfixed)", e.OS.Score, e.OS.Actionable, e.OS.Total(), e.OS.Fixable, e.OS.Unfixed))
	}
	sort.SliceStable(worst, func(a, b int) bool { return worst[a].score > worst[b].score })
	for i, w := range worst {
		if i == 3 || w.score < RollupThreshold {
			break
		}
		e.Reasons = append(e.Reasons, fmt.Sprintf("container %s scores %d", w.name, w.score))
	}
	if e.Software.Score >= RollupThreshold {
		e.Reasons = append(e.Reasons, fmt.Sprintf("software outside the package manager scores %d", e.Software.Score))
	}
	if in.PrivilegedLXC && e.Score >= RollupThreshold {
		e.Reasons = append(e.Reasons, "privileged container: a compromise here is root on its Proxmox node")
	}
	return e
}

// GuestInput is one guest on a Proxmox node.
type GuestInput struct {
	Score         int
	PrivilegedLXC bool
}

// NodeScore rolls up a node: its own host's exposure and its guests', plus
// PrivLXCBonus per privileged LXC at or above RollupThreshold.
func NodeScore(own int, guests []GuestInput) int {
	children := []int{own}
	mods := 0
	for _, g := range guests {
		children = append(children, g.Score)
		if g.PrivilegedLXC && g.Score >= RollupThreshold {
			mods += PrivLXCBonus
		}
	}
	return Rollup(children, mods)
}

// DatacenterScore rolls up the nodes.
func DatacenterScore(nodes []int) int { return Rollup(nodes, 0) }

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
