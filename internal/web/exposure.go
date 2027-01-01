package web

import (
	"html/template"
	"sort"

	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// Exposure is stored per host scan; nodes and the datacenter are rolled up
// here, at render time, from the in-scope hosts' latest scans.

type hostExposure struct {
	ID, Name   string
	Value      risk.Value // expected exploitable vulnerabilities
	Fix        risk.Value // the part of Value that is fixable now
	Band       string
	Privileged bool       // a privileged LXC
	Adds       risk.Value // what it adds to its node: more than Value for a privileged LXC
	AddsFix    risk.Value // the fixable-now part of Adds
	Reasons    []string   // the host's own reasons, worst first
	Why        string     // one line: why the host has its band
	Spark      template.HTML
}

type nodeExposure struct {
	Name   string
	Value  risk.Value
	Fix    risk.Value
	Band   string
	Own    *hostExposure // the node itself, when scanned
	Guests []hostExposure
}

type dcExposure struct {
	Value                    risk.Value
	Fix                      risk.Value // the part of Value that is fixable now
	Band                     string
	OS, Containers, Software risk.Counts
	Scanned                  int // hosts with a scan
	Nodes                    map[string]*nodeExposure
	Top                      []hostExposure // most exposed hosts, at most 5
}

// Sources lists the finding counts by where they were found.
func (d *dcExposure) Sources() []exposureSource {
	return []exposureSource{
		{"OS packages", d.OS},
		{"Container images", d.Containers},
		{"Software outside the package manager", d.Software},
	}
}

type exposureSource struct {
	Name string
	risk.Counts
}

func scanExposureOf(h *store.Host) hostExposure {
	sc := h.Scan
	e := risk.ParseExposure(sc.Exposure)
	x := hostExposure{ID: h.ID, Name: h.Name, Value: risk.Value{Expected: sc.ExposureValue, KEV: e.KEV()}, Fix: e.Fixable(), Privileged: sc.Privileged, Reasons: e.Reasons, Why: e.Why}
	x.Band = x.Value.Band()
	x.Adds = risk.GuestValue(risk.GuestInput{Value: x.Value, PrivilegedLXC: x.Privileged})
	x.AddsFix = risk.GuestValue(risk.GuestInput{Value: x.Fix, PrivilegedLXC: x.Privileged})
	return x
}

// Action is the flag the exposure calls for: level and label.
func (x hostExposure) Action() (string, string) { return risk.Action(x.Value, x.Fix) }

// Awaiting reports whether next to nothing of a medium-or-more exposure is
// fixable now.
func (x hostExposure) Awaiting() bool { return risk.AwaitingUpstream(x.Value, x.Fix) }

// exposureSub is an exposure card's sub-line: the band and both parts.
func exposureSub(total, fix risk.Value) string {
	s := total.Band() + " · " + fix.String() + " fixable now"
	if risk.AwaitingUpstream(total, fix) {
		s += " · awaiting upstream fix"
	}
	return s
}

// exposureRollup sums exposure up from hosts to their nodes and the
// datacenter. Out-of-scope and unscanned hosts carry none.
func exposureRollup(hosts []*store.Host) *dcExposure {
	d := &dcExposure{Nodes: map[string]*nodeExposure{}}
	node := func(name string) *nodeExposure {
		n, ok := d.Nodes[name]
		if !ok {
			n = &nodeExposure{Name: name}
			d.Nodes[name] = n
		}
		return n
	}
	var all []hostExposure
	for _, h := range hosts {
		if !h.InScope() || h.Scan == nil {
			continue
		}
		d.Scanned++
		x := scanExposureOf(h)
		all = append(all, x)
		e := risk.ParseExposure(h.Scan.Exposure)
		d.OS = d.OS.Plus(e.OS)
		d.Containers = d.Containers.Plus(e.Containers)
		d.Software = d.Software.Plus(e.Software)
		if h.Kind == "node" {
			n := node(nodeName(h))
			n.Own = &x
			continue
		}
		n := node(h.Node)
		n.Guests = append(n.Guests, x)
	}
	var nodeValues, nodeFix []risk.Value
	for _, n := range d.Nodes {
		var own, ownFix risk.Value
		if n.Own != nil {
			own, ownFix = n.Own.Value, n.Own.Fix
		}
		gs := make([]risk.GuestInput, len(n.Guests))
		gf := make([]risk.GuestInput, len(n.Guests))
		for i, g := range n.Guests {
			gs[i] = risk.GuestInput{Value: g.Value, PrivilegedLXC: g.Privileged}
			gf[i] = risk.GuestInput{Value: g.Fix, PrivilegedLXC: g.Privileged}
		}
		n.Value = risk.NodeValue(own, gs)
		n.Fix = risk.NodeValue(ownFix, gf)
		n.Band = n.Value.Band()
		sort.SliceStable(n.Guests, func(i, j int) bool { return n.Guests[i].Adds.Expected > n.Guests[j].Adds.Expected })
		nodeValues = append(nodeValues, n.Value)
		nodeFix = append(nodeFix, n.Fix)
	}
	d.Value = risk.DatacenterValue(nodeValues)
	d.Fix = risk.DatacenterValue(nodeFix)
	d.Band = d.Value.Band()
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Value.KEV > 0 != (all[j].Value.KEV > 0) {
			return all[i].Value.KEV > 0
		}
		if all[i].Value.Expected != all[j].Value.Expected {
			return all[i].Value.Expected > all[j].Value.Expected
		}
		return all[i].Name < all[j].Name
	})
	for _, x := range all {
		if len(d.Top) == 5 || x.Value.IsZero() {
			break
		}
		d.Top = append(d.Top, x)
	}
	return d
}
