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

// Exposure is measured in expected exploitable vulnerabilities: the sum,
// over every finding, of the chance it is exploited. It is absolute and
// uncapped, so it adds up from findings to the datacenter and always ranks:
// twice the exploitable surface reads twice as high.

// EPSS is FIRST's probability of exploitation in the next 30 days. FIRST
// never publishes a score of exactly 0, so 0 means "not known" and adds
// nothing.
const (
	// KEVValue is the value of a finding listed in CISA KEV: it is being
	// exploited.
	KEVValue = 1.0
	// EPSSActionable: a finding at or above this is counted as actionable.
	EPSSActionable = 0.1
)

// Context multipliers and fixed points.
const (
	// EscapeFactor multiplies a container whose runtime settings make a
	// breakout reach the host.
	EscapeFactor = 1.5
	// StoppedFactor multiplies a stopped container.
	StoppedFactor = 0.5
	// PrivLXCFactor multiplies a privileged LXC toward its node: root in
	// that guest is root on the node.
	PrivLXCFactor = 1.5
	// RunningUnownedPoints is added per running executable no package owns.
	RunningUnownedPoints = 1.0
	// UnownedPoints is added per other executable no package owns.
	UnownedPoints = 0.25
	// UnownedMax caps what unowned executables add to a host.
	UnownedMax = 5.0
)

// Band thresholds: low below BandLow, medium below BandMedium, high below
// BandHigh, critical at or above it, or with any KEV finding.
const (
	BandLow    = 0.5
	BandMedium = 2.0
	BandHigh   = 5.0
)

// Finding is one vulnerability, wherever it was found.
type Finding struct {
	CVSS    float64
	EPSS    float64
	KEV     bool
	Fixable bool // a fixed version exists (a pending update, a newer package)
	// Hold is why an existing fix cannot be applied here (the OS does not
	// offer it, the image's maintainer has not republished, the digest is
	// pinned, …). A finding is fixable now when it is Fixable with no Hold.
	Hold string
	// Inert is why the finding cannot be exploited where it is installed
	// (see Inert); an inert finding adds nothing and is counted apart.
	Inert string
	// What and where, for the reason line: the vulnerability (a CVE when
	// there is one), the package and version it is in, and the fixed version.
	ID, Pkg, Version, Fix string
}

// Value is an amount of exposure: expected exploitable vulnerabilities,
// with the count of known-exploited findings behind it, which makes any
// amount critical.
type Value struct {
	Expected float64 `json:"expected"`
	KEV      int     `json:"kev"`
}

// Add returns v plus o.
func (v Value) Add(o Value) Value { return Value{v.Expected + o.Expected, v.KEV + o.KEV} }

// Scale multiplies the expected count by f; the KEV count is a count of
// findings and is not scaled.
func (v Value) Scale(f float64) Value { return Value{v.Expected * f, v.KEV} }

// Band is the exposure band of v.
func (v Value) Band() string { return ExposureBand(v.Expected, v.KEV) }

// IsZero reports whether v carries no exposure at all.
func (v Value) IsZero() bool { return v.Expected == 0 && v.KEV == 0 }

// String formats the expected count for display.
func (v Value) String() string { return FormatExpected(v.Expected) }

// FormatExpected formats an expected count: one decimal below 10, none
// above, and "<0.1" for a small non-zero amount.
func FormatExpected(x float64) string {
	switch {
	case x <= 0:
		return "0"
	case x < 0.05:
		return "<0.1"
	case x < 9.95:
		return fmt.Sprintf("%.1f", x)
	}
	return fmt.Sprintf("%.0f", x)
}

// FixableNow reports whether an action labrat offers applies f's fix: a
// pending update, a container update or a rebuild.
func (f Finding) FixableNow() bool { return f.Fixable && f.Hold == "" }

// LeafValue is one finding's chance of being exploited: 1 when it is in
// KEV, otherwise its EPSS. An unfixed finding keeps its value: there being no
// fix does not make a vulnerability less exploitable.
func LeafValue(f Finding) float64 {
	if f.KEV {
		return KEVValue
	}
	return max(f.EPSS, 0)
}

// Actionable reports whether a finding is known or likely to be exploited.
// It is a count for display; every finding adds its value.
func Actionable(f Finding) bool {
	return f.KEV || f.EPSS >= EPSSActionable
}

// FindingsValue sums one source's findings.
func FindingsValue(fs []Finding) Value {
	v, _ := FindingsSplit(fs)
	return v
}

// FindingsSplit sums one source's findings: all of them, and the ones that
// are fixable now.
func FindingsSplit(fs []Finding) (total, fix Value) {
	for _, f := range fs {
		if f.Inert != "" {
			continue
		}
		l := Value{Expected: LeafValue(f)}
		if f.KEV {
			l.KEV = 1
		}
		total = total.Add(l)
		if f.FixableNow() {
			fix = fix.Add(l)
		}
	}
	return total, fix
}

// Action levels: what a card or row asks of the owner. The band says how
// exposed something is; the action says whether anything can be done about
// it now.
const (
	ActNow         = "Act now"
	Mitigate       = "Mitigate"
	NeedsAttention = "Needs attention"
)

// Action is the flag for an exposure, from its total and its fixable-now
// share: level "bad", "warn" or "" and the label to show. The first match
// wins: a known-exploited finding with a fix, a critical fixable-now value,
// a known-exploited finding with no applicable fix (mitigate: isolate, stop
// or replace), a high fixable-now value. Nothing applicable, nothing asked.
func Action(total, fix Value) (level, label string) {
	switch {
	case fix.KEV > 0, fix.Expected >= BandHigh:
		return "bad", ActNow
	case total.KEV > fix.KEV:
		return "warn", Mitigate
	case fix.Expected >= BandMedium:
		return "warn", NeedsAttention
	}
	return "", ""
}

// AwaitingUpstream reports whether an exposure of medium or more has next
// to nothing fixable now: its fixes are waiting on someone else.
func AwaitingUpstream(total, fix Value) bool {
	b := total.Band()
	return (b == "medium" || b == "high" || b == "critical") && fix.KEV == 0 && fix.Expected < BandLow
}

// ExposureBand bands an expected count: any KEV finding is critical, and
// nothing at all is "none".
func ExposureBand(expected float64, kev int) string {
	switch {
	case kev > 0 || expected >= BandHigh:
		return "critical"
	case expected >= BandMedium:
		return "high"
	case expected >= BandLow:
		return "medium"
	case expected > 0:
		return "low"
	}
	return "none"
}

// Counts tallies the findings of one source.
type Counts struct {
	Fixable    int     `json:"fixable"`            // fixable now
	Awaiting   int     `json:"awaiting,omitempty"` // a fix exists, none applicable here
	Unfixed    int     `json:"unfixed"`            // no fixed version anywhere
	KEV        int     `json:"kev"`
	Actionable int     `json:"actionable"`
	Expected   float64 `json:"expected"`
	FixExp     float64 `json:"fix_exp,omitempty"` // the fixable-now share of Expected
	FixKEV     int     `json:"fix_kev,omitempty"` // KEV findings fixable now
	Inert      int     `json:"inert,omitempty"`   // left out of everything above
}

// Total is the number of findings that count: inert ones are left out.
func (c Counts) Total() int { return c.Fixable + c.Awaiting + c.Unfixed }

func (c *Counts) add(f Finding) {
	if f.Inert != "" {
		c.Inert++
		return
	}
	switch {
	case f.FixableNow():
		c.Fixable++
	case f.Fixable:
		c.Awaiting++
	default:
		c.Unfixed++
	}
	if f.KEV {
		c.KEV++
		if f.FixableNow() {
			c.FixKEV++
		}
	}
	if Actionable(f) {
		c.Actionable++
	}
}

// Value is the source's exposure.
func (c Counts) Value() Value { return Value{c.Expected, c.KEV} }

// FixValue is the source's fixable-now exposure.
func (c Counts) FixValue() Value { return Value{c.FixExp, c.FixKEV} }

// Plus sums two tallies.
func (c Counts) Plus(o Counts) Counts {
	return Counts{Fixable: c.Fixable + o.Fixable, Awaiting: c.Awaiting + o.Awaiting, Unfixed: c.Unfixed + o.Unfixed,
		KEV: c.KEV + o.KEV, Actionable: c.Actionable + o.Actionable, Expected: c.Expected + o.Expected,
		FixExp: c.FixExp + o.FixExp, FixKEV: c.FixKEV + o.FixKEV, Inert: c.Inert + o.Inert}
}

// Exposure is a host's exposure with the facts behind it, as stored on the
// scan (JSON) and shown in the UI and reviews.
type Exposure struct {
	Expected    float64  `json:"expected"` // expected exploitable vulnerabilities
	Band        string   `json:"band"`
	OS          Counts   `json:"os"`
	Containers  Counts   `json:"containers"`
	Software    Counts   `json:"software"`
	EscapeProne []string `json:"escape_prone,omitempty"` // containers with findings that can reach the host
	// Holds says why fixes that exist cannot be applied, per source, e.g.
	// "container ost: awaiting a new image from the maintainer".
	Holds          []string `json:"holds,omitempty"`
	Unowned        int      `json:"unowned,omitempty"`
	RunningUnowned int      `json:"running_unowned,omitempty"`
	PrivilegedLXC  bool     `json:"privileged_lxc,omitempty"`
	Reasons        []string `json:"reasons,omitempty"`
	// Why is the one-line reason for the band, naming the finding behind it,
	// e.g. "critical: 1 known exploited (CVE-… in pyarrow 20.0.0, fix 26.0.1)".
	Why string `json:"why,omitempty"`
}

// Inert is the number of inert findings from every source.
func (e Exposure) Inert() int { return e.OS.Inert + e.Containers.Inert + e.Software.Inert }

// KEV is the number of known-exploited findings from every source.
func (e Exposure) KEV() int { return e.OS.KEV + e.Containers.KEV + e.Software.KEV }

// Value is the host's exposure.
func (e Exposure) Value() Value { return Value{e.Expected, e.KEV()} }

// Fixable is the host's fixable-now exposure: the share of Value an action
// labrat offers would remove.
func (e Exposure) Fixable() Value {
	return e.OS.FixValue().Add(e.Containers.FixValue()).Add(e.Software.FixValue())
}

// Awaiting is the number of findings whose fix exists but cannot be applied.
func (e Exposure) Awaiting() int { return e.OS.Awaiting + e.Containers.Awaiting + e.Software.Awaiting }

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
	// Hold is why no action labrat offers gets this container a newer image
	// (see patch.ContainerHold); "" when an update or rebuild is available.
	// It holds every fix in the image.
	Hold string
}

// EscapeProne reports whether runtime flags let a breakout reach the host:
// privileged, pid-host, docker-sock or cap-sys-admin. net-host shares the
// host's network but gives no path to root on it, so it does not count.
func EscapeProne(flags []string) bool {
	for _, f := range flags {
		if f != "net-host" {
			return true
		}
	}
	return false
}

// findings are the container's findings with its hold applied.
func (c ContainerInput) findings() []Finding {
	if c.Hold == "" {
		return c.Findings
	}
	out := make([]Finding, len(c.Findings))
	for i, f := range c.Findings {
		if f.Fixable && f.Hold == "" {
			f.Hold = c.Hold
		}
		out[i] = f
	}
	return out
}

// ContainerValue is a container's exposure: its image's findings, ×
// EscapeFactor when it is escape-prone and × StoppedFactor when stopped.
func ContainerValue(c ContainerInput) Value {
	v, _ := ContainerSplit(c)
	return v
}

// ContainerSplit is a container's exposure and its fixable-now share, with
// the same multipliers on both.
func ContainerSplit(c ContainerInput) (total, fix Value) {
	total, fix = FindingsSplit(c.findings())
	f := 1.0
	if EscapeProne(c.Escape) {
		f *= EscapeFactor
	}
	if !c.Running {
		f *= StoppedFactor
	}
	return total.Scale(f), fix.Scale(f)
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

// HostExposure sums a host's findings into its exposure.
func HostExposure(in HostInput) Exposure {
	var e Exposure
	e.PrivilegedLXC = in.PrivilegedLXC
	e.Unowned, e.RunningUnowned = in.Unowned, in.RunningUnowned

	var top []placed
	for _, f := range in.OS {
		e.OS.add(f)
		top = append(top, placed{f, ""})
	}
	t, fx := FindingsSplit(in.OS)
	e.OS.Expected, e.OS.FixExp = t.Expected, fx.Expected
	if e.OS.Awaiting > 0 {
		e.Holds = append(e.Holds, fmt.Sprintf("OS packages: %s fixed upstream but not offered to this host", plural(e.OS.Awaiting, "finding", "findings")))
	}

	for _, f := range in.Software {
		e.Software.add(f)
		top = append(top, placed{f, "software outside the package manager"})
	}
	t, fx = FindingsSplit(in.Software)
	e.Software.Expected, e.Software.FixExp = t.Expected, fx.Expected

	type scored struct {
		name string
		v    float64
	}
	var worst []scored
	for _, c := range in.Containers {
		held := 0
		for _, f := range c.findings() {
			e.Containers.add(f)
			top = append(top, placed{f, "container " + c.Name})
			if f.Inert == "" && f.Fixable && !f.FixableNow() {
				held++
			}
		}
		v, fv := ContainerSplit(c)
		e.Containers.Expected += v.Expected
		e.Containers.FixExp += fv.Expected
		if held > 0 && c.Hold != "" {
			e.Holds = append(e.Holds, "container "+c.Name+": "+c.Hold)
		}
		if EscapeProne(c.Escape) && len(c.Findings) > 0 {
			e.EscapeProne = append(e.EscapeProne, c.Name)
		}
		if v.Expected > 0 {
			worst = append(worst, scored{c.Name, v.Expected})
		}
	}

	unowned := min(RunningUnownedPoints*float64(in.RunningUnowned)+
		UnownedPoints*float64(max(in.Unowned-in.RunningUnowned, 0)), UnownedMax)
	e.Expected = e.OS.Expected + e.Containers.Expected + e.Software.Expected + unowned
	e.Band = e.Value().Band()
	e.Why = why(e, top)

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
	if e.OS.Expected >= BandLow {
		e.Reasons = append(e.Reasons, fmt.Sprintf("OS packages: ≈%s likely exploitable (%d of %d findings actionable: %d fixable now, %d awaiting a fix, %d unfixed)",
			FormatExpected(e.OS.Expected), e.OS.Actionable, e.OS.Total(), e.OS.Fixable, e.OS.Awaiting, e.OS.Unfixed))
	}
	sort.SliceStable(worst, func(a, b int) bool { return worst[a].v > worst[b].v })
	for i, w := range worst {
		if i == 3 || w.v < BandLow {
			break
		}
		e.Reasons = append(e.Reasons, fmt.Sprintf("container %s: ≈%s likely exploitable", w.name, FormatExpected(w.v)))
	}
	if e.Software.Expected >= BandLow {
		e.Reasons = append(e.Reasons, fmt.Sprintf("software outside the package manager: ≈%s likely exploitable", FormatExpected(e.Software.Expected)))
	}
	if in.PrivilegedLXC && e.Expected >= BandLow {
		e.Reasons = append(e.Reasons, "privileged container: a compromise here is root on its Proxmox node")
	}
	return e
}

// GuestInput is one guest on a Proxmox node.
type GuestInput struct {
	Value         Value
	PrivilegedLXC bool
}

// GuestValue is what a guest adds to its node: a privileged LXC counts
// PrivLXCFactor times.
func GuestValue(g GuestInput) Value {
	if g.PrivilegedLXC {
		return g.Value.Scale(PrivLXCFactor)
	}
	return g.Value
}

// NodeValue sums a node: its own host's exposure and what each guest adds.
func NodeValue(own Value, guests []GuestInput) Value {
	v := own
	for _, g := range guests {
		v = v.Add(GuestValue(g))
	}
	return v
}

// DatacenterValue sums the nodes.
func DatacenterValue(nodes []Value) Value {
	var v Value
	for _, n := range nodes {
		v = v.Add(n)
	}
	return v
}

// placed is a finding and where it was found ("" for OS packages).
type placed struct {
	f     Finding
	where string
}

// why is the band's reason line: the known-exploited findings when there
// are any (they make it critical), otherwise the likeliest finding.
func why(e Exposure, fs []placed) string {
	if e.Band == "" || e.Band == "none" {
		return ""
	}
	var kev []placed
	var best, bestFix *placed
	for i := range fs {
		p := &fs[i]
		if p.f.Inert != "" {
			continue
		}
		if p.f.KEV {
			kev = append(kev, *p)
		}
		if LeafValue(p.f) > 0 && (best == nil || LeafValue(p.f) > LeafValue(best.f)) {
			best = p
		}
		if p.f.FixableNow() && LeafValue(p.f) > 0 && (bestFix == nil || LeafValue(p.f) > LeafValue(bestFix.f)) {
			bestFix = p
		}
	}
	if len(kev) > 0 {
		sort.SliceStable(kev, func(a, b int) bool { return kev[a].f.CVSS > kev[b].f.CVSS })
		more := ""
		if len(kev) > 1 {
			more = fmt.Sprintf(", and %d more", len(kev)-1)
		}
		line := fmt.Sprintf("%s: %s (%s%s)", e.Band, plural(len(kev), "known exploited", "known exploited"), describe(kev[0]), more)
		if e.Fixable().KEV == 0 {
			line += "; no fix applicable yet: mitigate"
		}
		return line
	}
	fix := e.Fixable()
	line := fmt.Sprintf("%s: ≈%s likely exploitable, ≈%s fixable now", e.Band, FormatExpected(e.Expected), FormatExpected(fix.Expected))
	if fix.Expected >= BandLow {
		if bestFix != nil {
			line += fmt.Sprintf("; likeliest fixable %s, EPSS %.0f%%", describe(*bestFix), bestFix.f.EPSS*100)
		}
		return line
	}
	if best != nil {
		line += fmt.Sprintf("; likeliest %s, EPSS %.0f%%", describe(*best), best.f.EPSS*100)
		switch {
		case best.f.Hold != "":
			line += "; nothing applicable yet: " + best.f.Hold
		case !best.f.Fixable:
			line += "; nothing applicable yet: no fixed version released"
		}
	}
	return line
}

// describe names a finding: "CVE-… in pyarrow 20.0.0 in container x, fix 26.0.1".
func describe(p placed) string {
	s := p.f.ID
	if s == "" {
		s = "a finding"
	}
	if p.f.Pkg != "" {
		s += " in " + strings.TrimSpace(p.f.Pkg+" "+p.f.Version)
	}
	if p.where != "" {
		s += " in " + p.where
	}
	if p.f.Fix != "" {
		s += ", fix " + p.f.Fix
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
