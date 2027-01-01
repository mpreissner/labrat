package web

import (
	"sort"

	"github.com/mpreissner/labrat/internal/risk"
	"github.com/mpreissner/labrat/internal/store"
)

// Exposure is stored per host scan; nodes and the datacenter are rolled up
// here, at render time, from the in-scope hosts' latest scans.

type hostExposure struct {
	ID, Name   string
	Score      int
	Band       string
	Privileged bool     // a privileged LXC
	Bonus      int      // what it adds to its node beyond its score
	Reasons    []string // the host's own reasons, worst first
}

type nodeExposure struct {
	Name   string
	Score  int
	Band   string
	Own    *hostExposure // the node itself, when scanned
	Guests []hostExposure
}

type dcExposure struct {
	Score                    int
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
	x := hostExposure{ID: h.ID, Name: h.Name, Score: sc.ExposureScore, Band: sc.ExposureBand, Privileged: sc.Privileged}
	if x.Band == "" {
		x.Band = risk.ExposureBand(x.Score)
	}
	if x.Privileged && x.Score >= risk.RollupThreshold {
		x.Bonus = risk.PrivLXCBonus
	}
	x.Reasons = risk.ParseExposure(sc.Exposure).Reasons
	return x
}

// exposureRollup rolls exposure up from hosts to their nodes and the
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
		d.OS = addCounts(d.OS, e.OS)
		d.Containers = addCounts(d.Containers, e.Containers)
		d.Software = addCounts(d.Software, e.Software)
		if h.Kind == "node" {
			n := node(nodeName(h))
			n.Own = &x
			continue
		}
		n := node(h.Node)
		n.Guests = append(n.Guests, x)
	}
	var nodeScores []int
	for _, n := range d.Nodes {
		own := 0
		if n.Own != nil {
			own = n.Own.Score
		}
		gs := make([]risk.GuestInput, len(n.Guests))
		for i, g := range n.Guests {
			gs[i] = risk.GuestInput{Score: g.Score, PrivilegedLXC: g.Privileged}
		}
		n.Score = risk.NodeScore(own, gs)
		n.Band = risk.ExposureBand(n.Score)
		sort.SliceStable(n.Guests, func(i, j int) bool { return n.Guests[i].Score > n.Guests[j].Score })
		nodeScores = append(nodeScores, n.Score)
	}
	d.Score = risk.DatacenterScore(nodeScores)
	d.Band = risk.ExposureBand(d.Score)
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Score != all[j].Score {
			return all[i].Score > all[j].Score
		}
		return all[i].Name < all[j].Name
	})
	for _, x := range all {
		if len(d.Top) == 5 || x.Score == 0 {
			break
		}
		d.Top = append(d.Top, x)
	}
	return d
}

func addCounts(a, b risk.Counts) risk.Counts {
	return risk.Counts{Fixable: a.Fixable + b.Fixable, Unfixed: a.Unfixed + b.Unfixed, KEV: a.KEV + b.KEV, Score: max(a.Score, b.Score)}
}
